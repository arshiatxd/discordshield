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
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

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
    private var serverSocket: ServerSocket? = null
    private var scope: CoroutineScope? = null
    private var acceptJob: Job? = null
    private var udpRelay: UdpVoiceRelay? = null

    fun setBackendPort(port: Int) = backendPort.set(port)
    fun getBackendPort(): Int = backendPort.get()
    fun connectionCount(): Long = totalConnections.get()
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
        if (bp <= 0) {
            writeSocksReply(clientOut, 0x01)
            return
        }

        if (atyp == 0x01 || atyp == 0x04) {
            val ip = InetAddress.getByAddress(rawAddr)
            if (CleanDnsService.isKnownIspBlockIp(ip)) {
                writeSocksReply(clientOut, 0x04)
                return
            }
            val upstream = connectBackend(bp, buildIpRequest(atyp, rawAddr, port))
            if (upstream == null) {
                writeSocksReply(clientOut, 0x05)
                return
            }
            upstream.use {
                writeSocksReply(clientOut, 0x00)
                relayBidirectional(client, clientIn, clientOut, it)
            }
            return
        }

        val host = domain ?: return
        val candidates = dnsService.resolveIPv4Candidates(host, bp).take(3)
        val attempts = mutableListOf<Pair<Inet4Address?, ByteArray>>()
        for (ip in candidates) {
            attempts.add(ip to buildIpRequest(0x01, ip.address, port))
        }
        attempts.add(null to buildDomainRequest(host, port))

        for ((ip, request) in attempts) {
            val upstream = connectBackend(bp, request)
            if (upstream != null) {
                upstream.use {
                    writeSocksReply(clientOut, 0x00)
                    relayBidirectional(client, clientIn, clientOut, it)
                }
                return
            }
            if (ip != null) dnsService.reportIpFailure(host, ip)
        }
        writeSocksReply(clientOut, 0x05)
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

        val lastClient = java.util.concurrent.atomic.AtomicReference<InetSocketAddress?>(null)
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
        fun reserveFreeLoopbackPort(): Int =
            ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
    }
}
