package com.discordshield.app.engine

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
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
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class SocksRelayServer(
    private val dnsService: CleanDnsService,
    val listenPort: Int = 1080,
    quicDecoy: ByteArray,
    stunDecoy: ByteArray,
    dtlsDecoy: ByteArray
) {
    private val running = AtomicBoolean(false)
    private val backendPort = AtomicInteger(0)
    private val totalConnections = AtomicLong(0L)
    private val proxiedConnections = AtomicLong(0L)
    private val directConnections = AtomicLong(0L)
    private var serverSocket: ServerSocket? = null
    private var scope: CoroutineScope? = null
    private var acceptJob: Job? = null
    private var udpRelay: UdpVoiceRelay? = null

    fun setBackendPort(port: Int) = backendPort.set(port)
    fun getBackendPort(): Int = backendPort.get()
    fun connectionCount(): Long = totalConnections.get()
    fun proxiedCount(): Long = proxiedConnections.get()
    fun directCount(): Long = directConnections.get()
    fun voiceStats(): UdpVoiceRelay.VoiceStats =
        udpRelay?.stats() ?: UdpVoiceRelay.VoiceStats(0, 0, 0, 0, 0)

    private val decoyQuic = quicDecoy
    private val decoyStun = stunDecoy
    private val decoyDtls = dtlsDecoy

    fun start() {
        if (!running.compareAndSet(false, true)) return
        val newScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        scope = newScope
        udpRelay = UdpVoiceRelay(
            dnsService = dnsService,
            scope = newScope,
            backendPortProvider = { backendPort.get() },
            quicDecoy = decoyQuic,
            stunDecoy = decoyStun,
            dtlsDecoy = decoyDtls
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
        val bp = backendPort.get()

        if (atyp == 0x03) {
            val host = domain ?: return
            if (shouldUseByeDpi(host, null)) {
                if (bp <= 0) {
                    writeSocksReply(clientOut, 0x01)
                    return
                }
                val candidates = dnsService.resolveIPv4Candidates(host, bp).take(3)
                val attempts = mutableListOf<Pair<Inet4Address?, ByteArray>>()
                for (ip in candidates) {
                    attempts.add(ip to buildIpRequest(0x01, ip.address, port))
                }
                attempts.add(null to buildDomainRequest(host, port))

                for ((ip, request) in attempts) {
                    val upstream = connectBackend(bp, request)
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

        if (port == 443 || port == 80) {
            writeSocksReply(clientOut, 0x00)
            val firstBuf = ByteArray(4096)
            val firstLen = try {
                client.soTimeout = 3000
                val n = clientIn.read(firstBuf)
                client.soTimeout = 0
                n
            } catch (_: Exception) {
                -1
            }
            if (firstLen <= 0) return

            val sniffedHost = if (port == 443) {
                extractTlsSni(firstBuf, firstLen)
            } else {
                extractHttpHost(firstBuf, firstLen)
            }
            val useByeDpi = shouldUseByeDpi(sniffedHost, ip)

            val upstream: Socket? = if (useByeDpi && bp > 0) {
                var dialed = connectBackend(bp, buildIpRequest(atyp, rawAddr, port))
                if (dialed == null && sniffedHost != null) {
                    val candidates = dnsService.resolveIPv4Candidates(sniffedHost, bp).take(3)
                    for (cand in candidates) {
                        dialed = connectBackend(bp, buildIpRequest(0x01, cand.address, port))
                        if (dialed != null) break
                        dnsService.reportIpFailure(sniffedHost, cand)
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
                upOut.write(firstBuf, 0, firstLen)
                upOut.flush()
                relayBidirectional(client, clientIn, clientOut, it)
            }
            return
        }

        val upstream = connectDirect(ip, port)
        if (upstream == null) {
            writeSocksReply(clientOut, 0x05)
            return
        }
        directConnections.incrementAndGet()
        upstream.use {
            writeSocksReply(clientOut, 0x00)
            relayBidirectional(client, clientIn, clientOut, it)
        }
    }

    private fun handleUdpAssociate(client: Socket, clientOut: OutputStream) {
        val relay = udpRelay ?: run {
            writeSocksReply(clientOut, 0x01)
            return
        }
        val localUdp = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val upstreamUdp = DatagramSocket()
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

        val upstreamReader = localScope.launch(Dispatchers.IO) {
            val buf = ByteArray(4096)
            while (active.get()) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    upstreamUdp.receive(pkt)
                    val target = lastClient.get() ?: continue
                    val header = UdpVoiceRelay.buildSocks5UdpHeader(pkt.address, pkt.port)
                    val framed = ByteArray(header.size + pkt.length)
                    System.arraycopy(header, 0, framed, 0, header.size)
                    System.arraycopy(buf, 0, framed, header.size, pkt.length)
                    localUdp.send(DatagramPacket(framed, framed.size, target))
                } catch (_: Exception) {
                    if (!active.get()) break
                }
            }
        }

        val clientReader = localScope.launch(Dispatchers.IO) {
            val buf = ByteArray(4096)
            while (active.get()) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    localUdp.receive(pkt)
                    val ep = InetSocketAddress(pkt.address, pkt.port)
                    lastClient.set(ep)
                    relay.handleClientDatagram(localUdp, upstreamUdp, buf, pkt.length, ep)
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
            try { localUdp.close() } catch (_: Exception) {}
            try { upstreamUdp.close() } catch (_: Exception) {}
            upstreamReader.cancel()
            clientReader.cancel()
        }
    }

    private fun connectDirect(ip: InetAddress, port: Int): Socket? {
        val socket = Socket()
        return try {
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(ip, port), 4000)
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
            socket.connect(InetSocketAddress(host, port), 4000)
            socket
        } catch (_: Exception) {
            try { socket.close() } catch (_: Exception) {}
            null
        }
    }

    private fun connectBackend(backendPort: Int, request: ByteArray): Socket? {
        val socket = Socket()
        return try {
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress("127.0.0.1", backendPort), 3500)
            socket.soTimeout = 4500
            val out = socket.getOutputStream()
            val input = DataInputStream(socket.getInputStream())
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val ver = input.readUnsignedByte()
            val method = input.readUnsignedByte()
            if (ver != 0x05 || method != 0x00) {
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

    private suspend fun relayBidirectional(
        client: Socket,
        clientIn: InputStream,
        clientOut: OutputStream,
        upstream: Socket
    ) {
        val s = scope ?: return
        val upIn = upstream.getInputStream()
        val upOut = upstream.getOutputStream()
        val j1 = s.launch(Dispatchers.IO) { copyStream(clientIn, upOut, upstream) }
        val j2 = s.launch(Dispatchers.IO) { copyStream(upIn, clientOut, client) }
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
