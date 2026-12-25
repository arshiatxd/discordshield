package com.discordshield.app.engine

import com.discordshield.app.model.TlsFragmentMode
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExecutorCoroutineDispatcher
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.io.DataInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class SocksRelayServer(
    private val dnsService: CleanDnsService,
    val listenPort: Int = 1080,
    quicDecoy: ByteArray,
    stunDecoy: ByteArray,
    dtlsDecoy: ByteArray,
    private val socketProtector: ((Socket) -> Unit)? = null,
    private val datagramProtector: ((DatagramSocket) -> Unit)? = null,
    private val telegramRelay: TelegramMtProxyRelay? = null
) {
    enum class UpstreamMode {
        BYEDPI,
        TIMED_FRAGMENT,
        SOCKS5,
        HTTP
    }

    data class UpstreamConfig(
        val mode: UpstreamMode = UpstreamMode.BYEDPI,
        val host: String = "127.0.0.1",
        val port: Int = 0,
        val username: String? = null,
        val password: String? = null,
        val routeAllThroughUpstream: Boolean = false,
        val fragmentMode: TlsFragmentMode = TlsFragmentMode.NONE
    )

    private val running = AtomicBoolean(false)
    private val upstreamRef = AtomicReference(UpstreamConfig())
    private val totalConnections = AtomicLong(0L)
    private val proxiedConnections = AtomicLong(0L)
    private val directConnections = AtomicLong(0L)
    private val failedConnections = AtomicLong(0L)
    private var serverSocket: ServerSocket? = null
    private var dispatcher: ExecutorCoroutineDispatcher? = null
    private var scope: CoroutineScope? = null
    private var acceptJob: Job? = null
    private var udpRelay: UdpVoiceRelay? = null

    fun setBackendPort(port: Int) {
        upstreamRef.set(UpstreamConfig(UpstreamMode.BYEDPI, "127.0.0.1", port, routeAllThroughUpstream = false))
    }

    fun setTimedFragment(mode: TlsFragmentMode) {
        upstreamRef.set(
            UpstreamConfig(
                mode = UpstreamMode.TIMED_FRAGMENT,
                host = "127.0.0.1",
                port = 1,
                routeAllThroughUpstream = false,
                fragmentMode = mode
            )
        )
    }

    fun getBackendPort(): Int {
        val cfg = upstreamRef.get()
        return if (cfg.mode == UpstreamMode.BYEDPI) cfg.port else 0
    }

    fun setUpstream(config: UpstreamConfig) {
        upstreamRef.set(config)
    }

    fun getUpstream(): UpstreamConfig = upstreamRef.get()

    fun connectionCount(): Long = totalConnections.get()
    fun proxiedCount(): Long = proxiedConnections.get()
    fun directCount(): Long = directConnections.get()
    fun failedCount(): Long = failedConnections.get()
    fun voiceStats(): UdpVoiceRelay.VoiceStats =
        udpRelay?.stats() ?: UdpVoiceRelay.VoiceStats(0, 0, 0, 0, 0)

    private val decoyQuic = quicDecoy
    private val decoyStun = stunDecoy
    private val decoyDtls = dtlsDecoy

    fun start() {
        if (!running.compareAndSet(false, true)) return
        val pool = Executors.newCachedThreadPool { r ->
            Thread(r, "ShieldRelay").apply { isDaemon = true }
        }
        val execDispatcher = pool.asCoroutineDispatcher()
        dispatcher = execDispatcher
        val newScope = CoroutineScope(SupervisorJob() + execDispatcher)
        scope = newScope

        udpRelay = UdpVoiceRelay(
            dnsService = dnsService,
            scope = newScope,
            backendPortProvider = { getBackendPort() },
            quicDecoy = decoyQuic,
            stunDecoy = decoyStun,
            dtlsDecoy = decoyDtls,
            skipQuicDropProvider = {
                val m = upstreamRef.get().mode
                m != UpstreamMode.BYEDPI && m != UpstreamMode.TIMED_FRAGMENT
            }
        ).also { it.resetCounters() }

        val listener = ServerSocket()
        listener.reuseAddress = true
        listener.bind(InetSocketAddress("127.0.0.1", listenPort))
        serverSocket = listener

        acceptJob = newScope.launch {
            while (running.get()) {
                val client = try {
                    listener.accept()
                } catch (_: Exception) {
                    break
                }
                launch { handleClient(client) }
            }
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        acceptJob?.cancel()
        acceptJob = null
        scope?.cancel()
        scope = null
        try {
            dispatcher?.close()
        } catch (_: Exception) {
        }
        dispatcher = null
    }

    private suspend fun handleClient(client: Socket) {
        try {
            client.tcpNoDelay = true
            val input = DataInputStream(client.getInputStream())
            val output = client.getOutputStream()

            val ver = input.readUnsignedByte()
            if (ver != 0x05) return
            val nMethods = input.readUnsignedByte()
            val methods = ByteArray(nMethods)
            input.readFully(methods)

            if (!methods.any { it.toInt() == 0x00 }) {
                output.write(byteArrayOf(0x05, 0xFF.toByte()))
                output.flush()
                return
            }
            output.write(byteArrayOf(0x05, 0x00))
            output.flush()

            val reqVer = input.readUnsignedByte()
            val cmd = input.readUnsignedByte()
            input.readUnsignedByte()
            val atyp = input.readUnsignedByte()
            if (reqVer != 0x05) return

            var domain: String? = null
            val rawAddr: ByteArray
            when (atyp) {
                0x01 -> {
                    rawAddr = ByteArray(4)
                    input.readFully(rawAddr)
                }
                0x04 -> {
                    rawAddr = ByteArray(16)
                    input.readFully(rawAddr)
                }
                0x03 -> {
                    val len = input.readUnsignedByte()
                    val nameBytes = ByteArray(len)
                    input.readFully(nameBytes)
                    domain = String(nameBytes, Charsets.US_ASCII)
                    rawAddr = nameBytes
                }
                else -> {
                    writeSocksReply(output, 0x08)
                    return
                }
            }
            val port = input.readUnsignedShort()
            totalConnections.incrementAndGet()

            when (cmd) {
                0x01 -> handleTcpConnect(client, input, output, atyp, domain, rawAddr, port)
                0x03 -> handleUdpAssociate(client, output)
                else -> writeSocksReply(output, 0x07)
            }
        } catch (_: Exception) {
        } finally {
            try {
                client.close()
            } catch (_: Exception) {
            }
        }
    }

    private suspend fun handleTcpConnect(
        client: Socket,
        clientIn: InputStream,
        clientOut: OutputStream,
        atyp: Int,
        domain: String?,
        rawAddr: ByteArray,
        port: Int
    ) {
        val cfg = upstreamRef.get()
        val bp = if (cfg.mode == UpstreamMode.BYEDPI) cfg.port else 0

        if (atyp == 0x03) {
            val host = domain ?: return
            val useUpstream = cfg.routeAllThroughUpstream || shouldUseByeDpi(host, null)
            if (useUpstream) {
                if (cfg.port <= 0) {
                    writeSocksReply(clientOut, 0x01)
                    return
                }
                if (cfg.mode == UpstreamMode.SOCKS5 || cfg.mode == UpstreamMode.HTTP) {
                    val upstream = connectCustomUpstreamDomain(cfg, host, port)
                    if (upstream != null) {
                        proxiedConnections.incrementAndGet()
                        upstream.use {
                            writeSocksReply(clientOut, 0x00)
                            relayBidirectional(client, clientIn, clientOut, it)
                        }
                        return
                    }
                    failedConnections.incrementAndGet()
                    DiagnosticTracker.recordRelayError("upstream ${cfg.mode} $host:$port failed")
                    writeSocksReply(clientOut, 0x05)
                    return
                }

                if (cfg.mode == UpstreamMode.TIMED_FRAGMENT) {
                    val candidates = dnsService.resolveIPv4Candidates(host, 0).take(4)
                    for (ip in candidates) {
                        val upstream = connectDirect(ip, port)
                        if (upstream != null) {
                            proxiedConnections.incrementAndGet()
                            upstream.use {
                                writeSocksReply(clientOut, 0x00)
                                val firstPacket = readInitialPeek(client, clientIn, port == 443)
                                if (firstPacket != null && firstPacket.isNotEmpty()) {
                                    TimedTlsFragmenter.writeInitialPayload(it.getOutputStream(), firstPacket, cfg.fragmentMode)
                                }
                                relayBidirectional(client, clientIn, clientOut, it)
                            }
                            return
                        }
                        dnsService.reportIpFailure(host, ip)
                    }
                    failedConnections.incrementAndGet()
                    DiagnosticTracker.recordRelayError("frag $host:$port failed")
                    writeSocksReply(clientOut, 0x05)
                    return
                }

                val candidates = dnsService.resolveIPv4Candidates(host, bp).take(4)
                val attempts = mutableListOf<Pair<Inet4Address?, ByteArray>>()
                for (ip in candidates) {
                    attempts.add(ip to buildIpRequest(0x01, ip.address, port))
                }
                attempts.add(null to buildDomainRequest(host, port))

                for ((ip, request) in attempts) {
                    val upstream = connectSocks5Backend(cfg.host, cfg.port, null, null, request, protect = false)
                    if (upstream != null) {
                        proxiedConnections.incrementAndGet()
                        upstream.use {
                            writeSocksReply(clientOut, 0x00)
                            relayBidirectional(client, clientIn, clientOut, it)
                        }
                        return
                    }
                    if (ip != null) dnsService.reportIpFailure(host, ip)
                }
                failedConnections.incrementAndGet()
                DiagnosticTracker.recordRelayError("backend $host:$port failed")
                writeSocksReply(clientOut, 0x05)
                return
            }

            val candidates = dnsService.resolveIPv4Candidates(host, bp).take(3)
            if (candidates.isNotEmpty()) {
                for (ip in candidates) {
                    val upstream = connectDirect(ip, port)
                    if (upstream != null) {
                        directConnections.incrementAndGet()
                        upstream.use {
                            writeSocksReply(clientOut, 0x00)
                            relayBidirectional(client, clientIn, clientOut, it)
                        }
                        return
                    }
                    dnsService.reportIpFailure(host, ip)
                }
                failedConnections.incrementAndGet()
                DiagnosticTracker.recordRelayError("direct $host:$port failed")
                writeSocksReply(clientOut, 0x05)
                return
            }

            val fallbackDirect = connectDirectHost(host, port)
            if (fallbackDirect != null) {
                directConnections.incrementAndGet()
                fallbackDirect.use {
                    writeSocksReply(clientOut, 0x00)
                    relayBidirectional(client, clientIn, clientOut, it)
                }
                return
            }
            failedConnections.incrementAndGet()
            DiagnosticTracker.recordRelayError("direct-host $host:$port failed")
            writeSocksReply(clientOut, 0x05)
            return
        }

        if (atyp != 0x01 && atyp != 0x04) {
            writeSocksReply(clientOut, 0x08)
            return
        }

        val ip = InetAddress.getByAddress(rawAddr)
        if (CleanDnsService.isKnownIspBlockIp(ip)) {
            writeSocksReply(clientOut, 0x04)
            return
        }
        if (ip.hostAddress == "198.18.0.2" && port == 853) {
            writeSocksReply(clientOut, 0x05)
            return
        }

        if (cfg.routeAllThroughUpstream && cfg.port > 0 && cfg.mode != UpstreamMode.BYEDPI) {
            val hostStr = ip.hostAddress ?: return
            val upstream = connectCustomUpstreamIp(cfg, atyp, rawAddr, hostStr, port)
            if (upstream != null) {
                proxiedConnections.incrementAndGet()
                upstream.use {
                    writeSocksReply(clientOut, 0x00)
                    relayBidirectional(client, clientIn, clientOut, it)
                }
                return
            }
            writeSocksReply(clientOut, 0x05)
            return
        }

        if ((cfg.mode == UpstreamMode.BYEDPI || cfg.mode == UpstreamMode.TIMED_FRAGMENT) &&
            telegramRelay != null &&
            telegramRelay.shouldProxyDirect() &&
            TelegramMtProxyRelay.isTelegramPort(port) &&
            TelegramMtProxyRelay.dcForAddress(ip) != 0
        ) {
            writeSocksReply(clientOut, 0x00)
            telegramRelay.handleClientSocket(client, clientIn, clientOut, ip, port)
            return
        }

        if (port == 443 || port == 80) {
            writeSocksReply(clientOut, 0x00)
            val firstPacket = readInitialPeek(client, clientIn, port == 443)
            if (firstPacket == null || firstPacket.isEmpty()) return

            val sniffedHost = if (port == 443) {
                extractTlsSni(firstPacket, firstPacket.size)
            } else {
                extractHttpHost(firstPacket, firstPacket.size)
            }
            val useUpstream = cfg.routeAllThroughUpstream || shouldUseByeDpi(sniffedHost, ip)

            val upstream: Socket? = if (useUpstream && cfg.port > 0) {
                val dialed = if (cfg.mode == UpstreamMode.BYEDPI) {
                    var s = connectSocks5Backend(cfg.host, cfg.port, null, null, buildIpRequest(atyp, rawAddr, port), protect = false)
                    if (s == null && sniffedHost != null) {
                        val candidates = dnsService.resolveIPv4Candidates(sniffedHost, bp).take(4)
                        for (cand in candidates) {
                            s = connectSocks5Backend(cfg.host, cfg.port, null, null, buildIpRequest(0x01, cand.address, port), protect = false)
                            if (s != null) break
                            dnsService.reportIpFailure(sniffedHost, cand)
                        }
                    }
                    s
                } else if (cfg.mode == UpstreamMode.TIMED_FRAGMENT) {
                    var s = connectDirect(ip, port)
                    if (s == null && sniffedHost != null) {
                        val candidates = dnsService.resolveIPv4Candidates(sniffedHost, 0).take(4)
                        for (cand in candidates) {
                            s = connectDirect(cand, port)
                            if (s != null) break
                            dnsService.reportIpFailure(sniffedHost, cand)
                        }
                    }
                    s
                } else {
                    if (sniffedHost != null) {
                        connectCustomUpstreamDomain(cfg, sniffedHost, port)
                    } else {
                        connectCustomUpstreamIp(cfg, atyp, rawAddr, ip.hostAddress ?: "", port)
                    }
                }
                if (dialed != null) proxiedConnections.incrementAndGet()
                dialed
            } else {
                val dialed = connectDirect(ip, port)
                if (dialed != null) directConnections.incrementAndGet()
                dialed
            }

            if (upstream == null) return
            upstream.use {
                val upOut = it.getOutputStream()
                if (useUpstream && cfg.mode == UpstreamMode.TIMED_FRAGMENT) {
                    TimedTlsFragmenter.writeInitialPayload(upOut, firstPacket, cfg.fragmentMode)
                } else {
                    upOut.write(firstPacket)
                    upOut.flush()
                }
                relayBidirectional(client, clientIn, clientOut, it)
            }
            return
        }

        val upstream = if (cfg.routeAllThroughUpstream && cfg.port > 0) {
            if (cfg.mode == UpstreamMode.BYEDPI) {
                connectSocks5Backend(cfg.host, cfg.port, null, null, buildIpRequest(atyp, rawAddr, port), protect = false)
            } else {
                connectCustomUpstreamIp(cfg, atyp, rawAddr, ip.hostAddress ?: "", port)
            }?.also { proxiedConnections.incrementAndGet() }
        } else {
            connectDirect(ip, port)?.also { directConnections.incrementAndGet() }
        }

        if (upstream == null) {
            writeSocksReply(clientOut, 0x05)
            return
        }
        upstream.use {
            writeSocksReply(clientOut, 0x00)
            relayBidirectional(client, clientIn, clientOut, it)
        }
    }

    private fun readInitialPeek(client: Socket, clientIn: InputStream, isTls: Boolean): ByteArray? {
        return try {
            val maxBytes = 8192
            val buf = ByteArray(maxBytes)
            val deadline = System.currentTimeMillis() + 1500L
            client.soTimeout = 1500
            var total = clientIn.read(buf, 0, maxBytes)
            if (total <= 0) return null

            if (isTls && (buf[0].toInt() and 0xFF) == 0x16) {
                while (total < 5 && System.currentTimeMillis() < deadline) {
                    val remaining = (deadline - System.currentTimeMillis()).toInt().coerceAtLeast(100)
                    client.soTimeout = remaining
                    val n = clientIn.read(buf, total, 5 - total)
                    if (n <= 0) break
                    total += n
                }
                if (total >= 5) {
                    val recordLen = readU16(buf, 3)
                    val target = (5 + recordLen).coerceAtMost(maxBytes)
                    while (total < target && System.currentTimeMillis() < deadline) {
                        val remaining = (deadline - System.currentTimeMillis()).toInt().coerceAtLeast(100)
                        client.soTimeout = remaining
                        val n = clientIn.read(buf, total, target - total)
                        if (n <= 0) break
                        total += n
                    }
                }
            }
            client.soTimeout = 0
            buf.copyOf(total)
        } catch (_: Exception) {
            null
        }
    }

    private fun handleUdpAssociate(client: Socket, clientOut: OutputStream) {
        val relay = udpRelay ?: run {
            writeSocksReply(clientOut, 0x01)
            return
        }
        val localUdp = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val upstreamUdp = DatagramSocket()
        datagramProtector?.invoke(upstreamUdp)
        val bindPort = localUdp.localPort

        val reply = byteArrayOf(
            0x05, 0x00, 0x00, 0x01,
            127, 0, 0, 1,
            ((bindPort shr 8) and 0xFF).toByte(),
            (bindPort and 0xFF).toByte()
        )
        clientOut.write(reply)
        clientOut.flush()

        val lastClient = AtomicReference<InetSocketAddress?>(null)
        val localScope = scope ?: return
        val active = AtomicBoolean(true)

        val cfg = upstreamRef.get()
        var socksUdpCtrl: Socket? = null
        var socksUdpEndpoint: InetSocketAddress? = null
        if (cfg.mode == UpstreamMode.SOCKS5 && cfg.port > 0) {
            val res = openUpstreamSocksUdpAssociate(cfg)
            if (res != null) {
                socksUdpCtrl = res.first
                socksUdpEndpoint = res.second
            }
        }

        val upstreamReader = localScope.launch {
            val buf = ByteArray(4096)
            while (active.get()) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    upstreamUdp.receive(pkt)
                    val target = lastClient.get() ?: continue
                    if (socksUdpEndpoint != null && pkt.socketAddress == socksUdpEndpoint) {
                        localUdp.send(DatagramPacket(buf, pkt.length, target))
                    } else {
                        val header = UdpVoiceRelay.buildSocks5UdpHeader(pkt.address, pkt.port)
                        val framed = ByteArray(header.size + pkt.length)
                        System.arraycopy(header, 0, framed, 0, header.size)
                        System.arraycopy(buf, 0, framed, header.size, pkt.length)
                        localUdp.send(DatagramPacket(framed, framed.size, target))
                    }
                } catch (_: Exception) {
                    if (!active.get()) break
                }
            }
        }

        val clientReader = localScope.launch {
            val buf = ByteArray(4096)
            while (active.get()) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    localUdp.receive(pkt)
                    val ep = InetSocketAddress(pkt.address, pkt.port)
                    lastClient.set(ep)
                    if (socksUdpEndpoint != null) {
                        upstreamUdp.send(DatagramPacket(buf, pkt.length, socksUdpEndpoint))
                    } else {
                        relay.handleClientDatagram(localUdp, upstreamUdp, buf, pkt.length, ep)
                    }
                } catch (_: Exception) {
                    if (!active.get()) break
                }
            }
        }

        try {
            val sink = ByteArray(16)
            while (active.get()) {
                if (client.getInputStream().read(sink) == -1) break
            }
        } catch (_: Exception) {
        } finally {
            active.set(false)
            try { socksUdpCtrl?.close() } catch (_: Exception) {}
            try { localUdp.close() } catch (_: Exception) {}
            try { upstreamUdp.close() } catch (_: Exception) {}
            upstreamReader.cancel()
            clientReader.cancel()
        }
    }

    private fun openUpstreamSocksUdpAssociate(cfg: UpstreamConfig): Pair<Socket, InetSocketAddress>? {
        val isLoopback = cfg.host == "127.0.0.1" || cfg.host == "localhost" || cfg.host == "::1"
        val req = byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0)
        val socket = Socket()
        return try {
            socket.tcpNoDelay = true
            if (!isLoopback) socketProtector?.invoke(socket)
            socket.connect(InetSocketAddress(cfg.host, cfg.port), 2500)
            socket.soTimeout = 3000
            val out = socket.getOutputStream()
            val input = DataInputStream(socket.getInputStream())
            if (!performSocks5Auth(input, out, cfg.username, cfg.password)) {
                socket.close()
                return null
            }
            out.write(req)
            out.flush()
            val rVer = input.readUnsignedByte()
            val rRep = input.readUnsignedByte()
            input.readUnsignedByte()
            val rAtyp = input.readUnsignedByte()
            if (rVer != 0x05 || rRep != 0x00) {
                socket.close()
                return null
            }
            val bindIp = when (rAtyp) {
                0x01 -> {
                    val b = ByteArray(4)
                    input.readFully(b)
                    InetAddress.getByAddress(b)
                }
                0x04 -> {
                    val b = ByteArray(16)
                    input.readFully(b)
                    InetAddress.getByAddress(b)
                }
                0x03 -> {
                    val len = input.readUnsignedByte()
                    val b = ByteArray(len)
                    input.readFully(b)
                    InetAddress.getByName(String(b, Charsets.US_ASCII))
                }
                else -> {
                    socket.close()
                    return null
                }
            }
            val bindPort = input.readUnsignedShort()
            if (bindPort <= 0) {
                socket.close()
                return null
            }
            val resolvedIp = if (bindIp.isAnyLocalAddress) InetAddress.getByName(cfg.host) else bindIp
            socket.soTimeout = 0
            socket to InetSocketAddress(resolvedIp, bindPort)
        } catch (_: Exception) {
            try { socket.close() } catch (_: Exception) {}
            null
        }
    }

    private fun connectCustomUpstreamDomain(cfg: UpstreamConfig, host: String, port: Int): Socket? {
        val isLoopback = cfg.host == "127.0.0.1" || cfg.host == "localhost" || cfg.host == "::1"
        return when (cfg.mode) {
            UpstreamMode.SOCKS5 -> connectSocks5Backend(
                cfg.host,
                cfg.port,
                cfg.username,
                cfg.password,
                buildDomainRequest(host, port),
                protect = !isLoopback
            )
            UpstreamMode.HTTP -> connectHttpProxy(
                cfg.host,
                cfg.port,
                cfg.username,
                cfg.password,
                host,
                port,
                protect = !isLoopback
            )
            UpstreamMode.BYEDPI, UpstreamMode.TIMED_FRAGMENT -> null
        }
    }

    private fun connectCustomUpstreamIp(
        cfg: UpstreamConfig,
        atyp: Int,
        rawAddr: ByteArray,
        hostStr: String,
        port: Int
    ): Socket? {
        val isLoopback = cfg.host == "127.0.0.1" || cfg.host == "localhost" || cfg.host == "::1"
        return when (cfg.mode) {
            UpstreamMode.SOCKS5 -> connectSocks5Backend(
                cfg.host,
                cfg.port,
                cfg.username,
                cfg.password,
                buildIpRequest(atyp, rawAddr, port),
                protect = !isLoopback
            )
            UpstreamMode.HTTP -> connectHttpProxy(
                cfg.host,
                cfg.port,
                cfg.username,
                cfg.password,
                hostStr,
                port,
                protect = !isLoopback
            )
            UpstreamMode.BYEDPI, UpstreamMode.TIMED_FRAGMENT -> null
        }
    }

    private fun connectDirect(ip: InetAddress, port: Int): Socket? {
        val socket = Socket()
        return try {
            socket.tcpNoDelay = true
            socketProtector?.invoke(socket)
            socket.connect(InetSocketAddress(ip, port), 2600)
            socket
        } catch (_: Exception) {
            try { socket.close() } catch (_: Exception) {}
            null
        }
    }

    private fun connectDirectHost(host: String, port: Int): Socket? {
        val socket = Socket()
        return try {
            socket.tcpNoDelay = true
            socketProtector?.invoke(socket)
            socket.connect(InetSocketAddress(host, port), 2600)
            socket
        } catch (_: Exception) {
            try { socket.close() } catch (_: Exception) {}
            null
        }
    }

    private fun connectSocks5Backend(
        proxyHost: String,
        proxyPort: Int,
        username: String?,
        password: String?,
        request: ByteArray,
        protect: Boolean
    ): Socket? {
        val socket = Socket()
        return try {
            socket.tcpNoDelay = true
            if (protect) socketProtector?.invoke(socket)
            socket.connect(InetSocketAddress(proxyHost, proxyPort), 2600)
            socket.soTimeout = 5000
            val out = socket.getOutputStream()
            val input = DataInputStream(socket.getInputStream())
            if (!performSocks5Auth(input, out, username, password)) {
                socket.close()
                return null
            }
            out.write(request)
            out.flush()
            val rVer = input.readUnsignedByte()
            val rRep = input.readUnsignedByte()
            input.readUnsignedByte()
            val rAtyp = input.readUnsignedByte()
            val skip = when (rAtyp) {
                0x01 -> 4
                0x04 -> 16
                0x03 -> input.readUnsignedByte()
                else -> {
                    socket.close()
                    return null
                }
            }
            val discard = ByteArray(skip + 2)
            input.readFully(discard)
            if (rVer != 0x05 || rRep != 0x00) {
                socket.close()
                return null
            }
            socket.soTimeout = 0
            socket
        } catch (_: Exception) {
            try { socket.close() } catch (_: Exception) {}
            null
        }
    }

    private fun performSocks5Auth(
        input: DataInputStream,
        out: OutputStream,
        username: String?,
        password: String?
    ): Boolean {
        val hasCreds = !username.isNullOrEmpty()
        if (hasCreds) {
            out.write(byteArrayOf(0x05, 0x02, 0x00, 0x02))
        } else {
            out.write(byteArrayOf(0x05, 0x01, 0x00))
        }
        out.flush()
        val ver = input.readUnsignedByte()
        val method = input.readUnsignedByte()
        if (ver != 0x05) return false
        if (method == 0x00) return true
        if (method == 0x02 && hasCreds) {
            val uBytes = username!!.toByteArray(StandardCharsets.UTF_8)
            val pBytes = (password ?: "").toByteArray(StandardCharsets.UTF_8)
            if (uBytes.size > 255 || pBytes.size > 255) return false
            val authReq = ByteArray(3 + uBytes.size + pBytes.size)
            authReq[0] = 0x01
            authReq[1] = uBytes.size.toByte()
            System.arraycopy(uBytes, 0, authReq, 2, uBytes.size)
            authReq[2 + uBytes.size] = pBytes.size.toByte()
            System.arraycopy(pBytes, 0, authReq, 3 + uBytes.size, pBytes.size)
            out.write(authReq)
            out.flush()
            val aVer = input.readUnsignedByte()
            val aStatus = input.readUnsignedByte()
            return aVer == 0x01 && aStatus == 0x00
        }
        return false
    }

    private fun connectHttpProxy(
        proxyHost: String,
        proxyPort: Int,
        username: String?,
        password: String?,
        dstHost: String,
        dstPort: Int,
        protect: Boolean
    ): Socket? {
        val socket = Socket()
        return try {
            socket.tcpNoDelay = true
            if (protect) socketProtector?.invoke(socket)
            socket.connect(InetSocketAddress(proxyHost, proxyPort), 4000)
            socket.soTimeout = 5000
            val authority = if (dstHost.contains(':') && !dstHost.startsWith('[')) {
                "[$dstHost]:$dstPort"
            } else {
                "$dstHost:$dstPort"
            }
            val sb = StringBuilder()
            sb.append("CONNECT ").append(authority).append(" HTTP/1.1\r\n")
            sb.append("Host: ").append(authority).append("\r\n")
            if (!username.isNullOrEmpty()) {
                val raw = "$username:${password ?: ""}".toByteArray(StandardCharsets.UTF_8)
                val b64 = Base64.getEncoder().encodeToString(raw)
                sb.append("Proxy-Authorization: Basic ").append(b64).append("\r\n")
            }
            sb.append("\r\n")
            val out = socket.getOutputStream()
            out.write(sb.toString().toByteArray(StandardCharsets.US_ASCII))
            out.flush()

            val input = socket.getInputStream()
            val buf = ByteArray(4096)
            var total = 0
            while (total < buf.size) {
                val b = input.read()
                if (b == -1) {
                    socket.close()
                    return null
                }
                buf[total++] = b.toByte()
                if (total >= 4 &&
                    buf[total - 4] == '\r'.code.toByte() &&
                    buf[total - 3] == '\n'.code.toByte() &&
                    buf[total - 2] == '\r'.code.toByte() &&
                    buf[total - 1] == '\n'.code.toByte()
                ) {
                    break
                }
            }
            val statusLine = String(buf, 0, total, StandardCharsets.US_ASCII).lineSequence().firstOrNull() ?: ""
            val parts = statusLine.split(' ')
            val code = parts.getOrNull(1)?.toIntOrNull() ?: 0
            if (code !in 200..299) {
                socket.close()
                return null
            }
            socket.soTimeout = 0
            socket
        } catch (_: Exception) {
            try { socket.close() } catch (_: Exception) {}
            null
        }
    }

    private suspend fun relayBidirectional(
        client: Socket,
        clientIn: InputStream,
        clientOut: OutputStream,
        upstream: Socket
    ) {
        val s = scope ?: return
        val upIn = upstream.getInputStream()
        val upOut = upstream.getOutputStream()
        val j1 = s.launch { copyStream(clientIn, upOut, upstream) }
        val j2 = s.launch { copyStream(upIn, clientOut, client) }
        j1.join()
        j2.join()
    }

    private fun copyStream(src: InputStream, dst: OutputStream, target: Socket) {
        val buf = ByteArray(16384)
        try {
            while (true) {
                val read = src.read(buf)
                if (read <= 0) break
                dst.write(buf, 0, read)
                dst.flush()
            }
        } catch (_: Exception) {
        } finally {
            try { target.shutdownOutput() } catch (_: Exception) {}
        }
    }

    private fun writeSocksReply(out: OutputStream, code: Int) {
        out.write(byteArrayOf(0x05, code.toByte(), 0x00, 0x01, 0, 0, 0, 0, 0, 0))
        out.flush()
    }

    private fun buildIpRequest(atyp: Int, rawAddr: ByteArray, port: Int): ByteArray {
        val req = ByteArray(4 + rawAddr.size + 2)
        req[0] = 0x05
        req[1] = 0x01
        req[3] = atyp.toByte()
        System.arraycopy(rawAddr, 0, req, 4, rawAddr.size)
        req[4 + rawAddr.size] = ((port shr 8) and 0xFF).toByte()
        req[5 + rawAddr.size] = (port and 0xFF).toByte()
        return req
    }

    private fun buildDomainRequest(host: String, port: Int): ByteArray {
        val hostBytes = host.toByteArray(Charsets.US_ASCII)
        val len = hostBytes.size.coerceAtMost(255)
        val req = ByteArray(4 + 1 + len + 2)
        req[0] = 0x05
        req[1] = 0x01
        req[3] = 0x03
        req[4] = len.toByte()
        System.arraycopy(hostBytes, 0, req, 5, len)
        req[5 + len] = ((port shr 8) and 0xFF).toByte()
        req[6 + len] = (port and 0xFF).toByte()
        return req
    }

    companion object {
        fun shouldUseByeDpi(domain: String?, ip: InetAddress?): Boolean {
            if (domain != null) {
                return CleanDnsService.isDiscordManagedDomain(domain)
            }
            if (ip != null) {
                return CleanDnsService.isKnownDiscordEdgeIp(ip)
            }
            return false
        }

        fun extractTlsSni(data: ByteArray, length: Int): String? {
            if (length < 44) return null
            if ((data[0].toInt() and 0xFF) != 0x16) return null
            val recordLen = readU16(data, 3)
            val end = (5 + recordLen).coerceAtMost(length)
            if (end < 44) return null
            if ((data[5].toInt() and 0xFF) != 0x01) return null

            var offset = 43
            if (offset + 1 > end) return null
            val sessionIdLen = data[offset].toInt() and 0xFF
            offset += 1 + sessionIdLen

            if (offset + 2 > end) return null
            val cipherSuitesLen = readU16(data, offset)
            offset += 2 + cipherSuitesLen

            if (offset + 1 > end) return null
            val compressionLen = data[offset].toInt() and 0xFF
            offset += 1 + compressionLen

            if (offset + 2 > end) return null
            val extensionsLen = readU16(data, offset)
            offset += 2
            val extEnd = (offset + extensionsLen).coerceAtMost(end)

            while (offset + 4 <= extEnd) {
                val extType = readU16(data, offset)
                val extLen = readU16(data, offset + 2)
                offset += 4
                if (offset + extLen > extEnd) return null
                if (extType == 0x0000) {
                    if (extLen < 2) return null
                    val listLen = readU16(data, offset)
                    var pos = offset + 2
                    val listEnd = (pos + listLen).coerceAtMost(offset + extLen)
                    while (pos + 3 <= listEnd) {
                        val nameType = data[pos].toInt() and 0xFF
                        val nameLen = readU16(data, pos + 1)
                        pos += 3
                        if (pos + nameLen > listEnd) return null
                        if (nameType == 0 && nameLen > 0) {
                            return String(data, pos, nameLen, Charsets.US_ASCII)
                                .trim()
                                .trimEnd('.')
                                .lowercase(Locale.US)
                                .takeIf { it.isNotEmpty() }
                        }
                        pos += nameLen
                    }
                    return null
                }
                offset += extLen
            }
            return null
        }

        fun extractHttpHost(data: ByteArray, length: Int): String? {
            if (length <= 0) return null
            val raw = String(data, 0, length, Charsets.US_ASCII)
            val headerEnd = raw.indexOf("\r\n\r\n")
            val headerBlock = if (headerEnd >= 0) raw.substring(0, headerEnd) else raw
            val lines = headerBlock.split('\n')
            for (i in 1 until lines.size) {
                val line = lines[i].trimEnd('\r')
                if (line.startsWith("host:", ignoreCase = true)) {
                    val value = line.substring(5).trim()
                    if (value.isEmpty()) return null
                    val hostOnly = if (value.startsWith("[")) {
                        val closeIdx = value.indexOf(']')
                        if (closeIdx > 1) value.substring(1, closeIdx) else return null
                    } else {
                        val colonIdx = value.indexOf(':')
                        if (colonIdx > 0) value.substring(0, colonIdx) else value
                    }
                    return hostOnly.trim().trimEnd('.').lowercase(Locale.US).takeIf { it.isNotEmpty() }
                }
            }
            return null
        }

        private fun readU16(data: ByteArray, offset: Int): Int =
            ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

        fun reserveFreeLoopbackPort(): Int =
            ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
    }
}
