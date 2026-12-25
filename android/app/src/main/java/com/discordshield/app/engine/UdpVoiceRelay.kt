package com.discordshield.app.engine

import android.os.ParcelFileDescriptor
import com.discordshield.app.core.ByeDpiNative
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

class UdpVoiceRelay(
    private val dnsService: CleanDnsService,
    private val scope: CoroutineScope,
    private val backendPortProvider: () -> Int,
    private val quicDecoy: ByteArray,
    private val stunDecoy: ByteArray,
    private val dtlsDecoy: ByteArray,
    private val skipQuicDropProvider: () -> Boolean = { false }
) {
    private data class FlowKey(val dstHost: String, val dstPort: Int, val srcPort: Int)
    private data class FlowState(var lastDesyncMs: Long, var stunCount: Int, var dtlsDesynced: Boolean, var expiresAtMs: Long)

    private val flows = ConcurrentHashMap<FlowKey, FlowState>()
    private val desyncedPackets = AtomicLong(0L)
    private val discoveryPackets = AtomicLong(0L)
    private val stunPackets = AtomicLong(0L)
    private val dtlsPackets = AtomicLong(0L)
    private val dnsAnswered = AtomicLong(0L)

    fun resetCounters() {
        flows.clear()
        desyncedPackets.set(0L)
        discoveryPackets.set(0L)
        stunPackets.set(0L)
        dtlsPackets.set(0L)
        dnsAnswered.set(0L)
    }

    fun stats(): VoiceStats = VoiceStats(
        desyncedPackets.get(),
        discoveryPackets.get(),
        stunPackets.get(),
        dtlsPackets.get(),
        dnsAnswered.get()
    )

    data class VoiceStats(
        val packets: Long,
        val discovery: Long,
        val stun: Long,
        val dtls: Long,
        val dnsAnswered: Long
    )

    fun handleClientDatagram(
        clientSocket: DatagramSocket,
        upstreamSocket: DatagramSocket,
        packetData: ByteArray,
        packetLen: Int,
        clientEndpoint: InetSocketAddress
    ) {
        val parsed = parseSocks5UdpHeader(packetData, packetLen) ?: return
        val payload = packetData.copyOfRange(parsed.payloadOffset, packetLen)

        if (parsed.dstPort == 53) {
            scope.launch(Dispatchers.IO) {
                handleDnsQuery(clientSocket, clientEndpoint, parsed.rawHeader, payload)
            }
            return
        }

        if (!skipQuicDropProvider() && shouldDropQuic(parsed.dstHost, parsed.dstPort, payload)) {
            return
        }

        val immediateAddr = CleanDnsService.parseLiteralIPv4(parsed.dstHost)
            ?: if (parsed.dstHost.contains(':')) {
                try {
                    InetAddress.getByName(parsed.dstHost)
                } catch (_: Exception) {
                    null
                }
            } else {
                dnsService.getCachedIPv4(parsed.dstHost)
            }

        if (immediateAddr != null) {
            forwardDatagram(upstreamSocket, immediateAddr, parsed.dstHost, parsed.dstPort, clientEndpoint.port, payload)
        } else {
            scope.launch(Dispatchers.IO) {
                val resolved = dnsService.resolveIPv4Candidates(parsed.dstHost, backendPortProvider()).firstOrNull()
                    ?: return@launch
                forwardDatagram(upstreamSocket, resolved, parsed.dstHost, parsed.dstPort, clientEndpoint.port, payload)
            }
        }
    }

    private fun forwardDatagram(
        upstreamSocket: DatagramSocket,
        targetAddr: InetAddress,
        dstHost: String,
        dstPort: Int,
        srcPort: Int,
        payload: ByteArray
    ) {
        if (payload.isNotEmpty()) {
            maybeSendVoiceDecoys(upstreamSocket, targetAddr, dstHost, dstPort, srcPort, payload)
        }

        try {
            upstreamSocket.send(DatagramPacket(payload, payload.size, targetAddr, dstPort))
        } catch (_: Exception) {
        }
    }

    private suspend fun handleDnsQuery(
        clientSocket: DatagramSocket,
        clientEndpoint: InetSocketAddress,
        origSocksHeader: ByteArray,
        query: ByteArray
    ) {
        val question = CleanDnsService.tryExtractQuestion(query) ?: return
        val response = when {
            question.qclass == 1 && question.qtype == 1 -> {
                val ips = dnsService.resolveIPv4Candidates(question.qname, backendPortProvider())
                if (ips.isEmpty()) return
                CleanDnsService.buildDnsResponse(query, ips, emptyNoError = false)
            }
            question.qclass == 1 && (question.qtype == 28 || question.qtype == 65) -> {
                CleanDnsService.buildDnsResponse(query, emptyList(), emptyNoError = true)
            }
            else -> {
                CleanDnsService.buildDnsResponse(query, emptyList(), emptyNoError = true)
            }
        } ?: return

        val framed = ByteArray(origSocksHeader.size + response.size)
        System.arraycopy(origSocksHeader, 0, framed, 0, origSocksHeader.size)
        System.arraycopy(response, 0, framed, origSocksHeader.size, response.size)
        try {
            clientSocket.send(DatagramPacket(framed, framed.size, clientEndpoint))
            dnsAnswered.incrementAndGet()
        } catch (_: Exception) {
        }
    }

    private fun maybeSendVoiceDecoys(
        upstream: DatagramSocket,
        targetAddr: InetAddress,
        dstHost: String,
        dstPort: Int,
        srcPort: Int,
        payload: ByteArray
    ) {
        val isDiscovery = isDiscordDiscovery(payload)
        val isStun = isStunPacket(payload)
        val isDtls = isVoicePort(dstPort) && isDtlsHandshake(payload)
        if (!isDiscovery && !isStun && !isDtls) return

        val now = System.currentTimeMillis()
        val key = FlowKey(dstHost, dstPort, srcPort)
        pruneIfNeeded(now)

        val state = flows[key]
        val shouldSend = when {
            isDiscovery -> {
                if (state == null || now - state.lastDesyncMs >= 400L) {
                    flows[key] = FlowState(now, state?.stunCount ?: 0, state?.dtlsDesynced ?: false, now + 180_000L)
                    true
                } else {
                    false
                }
            }
            isStun -> {
                if (state == null || state.stunCount == 0) {
                    flows[key] = FlowState(now, 1, state?.dtlsDesynced ?: false, now + 180_000L)
                    true
                } else {
                    val cooldown = if (state.stunCount < 3) 400L else 1500L
                    if (now - state.lastDesyncMs >= cooldown) {
                        state.lastDesyncMs = now
                        state.stunCount = (state.stunCount + 1).coerceAtMost(1000)
                        state.expiresAtMs = now + 180_000L
                        true
                    } else {
                        false
                    }
                }
            }
            else -> {
                if (state == null || !state.dtlsDesynced || now - state.lastDesyncMs >= 2000L) {
                    flows[key] = FlowState(now, state?.stunCount ?: 0, true, now + 180_000L)
                    true
                } else {
                    false
                }
            }
        }

        if (!shouldSend) return

        when {
            isDiscovery -> {
                discoveryPackets.incrementAndGet()
                sendBurst(upstream, targetAddr, dstHost, dstPort, byteArrayOf(0x00), 1, 0)
                sendBurst(upstream, targetAddr, dstHost, dstPort, byteArrayOf(0x01), 1, 0)
                sendBurst(upstream, targetAddr, dstHost, dstPort, quicDecoy, 1, 4)
                sendBurst(upstream, targetAddr, dstHost, dstPort, quicDecoy, 2, 6)
                sendBurst(upstream, targetAddr, dstHost, dstPort, quicDecoy, 1, 0)
                sendBurst(upstream, targetAddr, dstHost, dstPort, stunDecoy, 1, 4)
                sendBurst(upstream, targetAddr, dstHost, dstPort, stunDecoy, 1, 0)
                sendBurst(upstream, targetAddr, dstHost, dstPort, stunDecoy2, 1, 0)
            }
            isStun -> {
                stunPackets.incrementAndGet()
                sendBurst(upstream, targetAddr, dstHost, dstPort, byteArrayOf(0x00), 1, 0)
                sendBurst(upstream, targetAddr, dstHost, dstPort, byteArrayOf(0x01), 1, 0)
                sendBurst(upstream, targetAddr, dstHost, dstPort, stunDecoy, 1, 4)
                sendBurst(upstream, targetAddr, dstHost, dstPort, stunDecoy, 1, 6)
                sendBurst(upstream, targetAddr, dstHost, dstPort, stunDecoy, 1, 0)
                sendBurst(upstream, targetAddr, dstHost, dstPort, stunDecoy2, 1, 0)
                sendBurst(upstream, targetAddr, dstHost, dstPort, quicDecoy, 1, 6)
                sendBurst(upstream, targetAddr, dstHost, dstPort, quicDecoy, 1, 0)
            }
            else -> {
                dtlsPackets.incrementAndGet()
                sendBurst(upstream, targetAddr, dstHost, dstPort, byteArrayOf(0x00), 1, 0)
                sendBurst(upstream, targetAddr, dstHost, dstPort, byteArrayOf(0x01), 1, 0)
                sendBurst(upstream, targetAddr, dstHost, dstPort, dtlsDecoy, 1, 4)
                sendBurst(upstream, targetAddr, dstHost, dstPort, dtlsDecoy, 1, 6)
                sendBurst(upstream, targetAddr, dstHost, dstPort, dtlsDecoy, 1, 0)
                sendBurst(upstream, targetAddr, dstHost, dstPort, quicDecoy, 1, 6)
            }
        }
    }

    private fun sendBurst(
        upstream: DatagramSocket,
        targetAddr: InetAddress,
        dstHost: String,
        dstPort: Int,
        payload: ByteArray,
        count: Int,
        ttl: Int
    ) {
        if (payload.isEmpty()) return
        val numericIp = targetAddr.hostAddress ?: dstHost
        repeat(count) {
            if (ttl > 0) {
                val fd = try {
                    ParcelFileDescriptor.fromDatagramSocket(upstream).fd
                } catch (_: Exception) {
                    -1
                }
                if (fd >= 0) {
                    val sent = try {
                        ByeDpiNative.jniSendUdpWithTtl(fd, payload, payload.size, numericIp, dstPort, ttl)
                    } catch (_: Throwable) {
                        -1
                    }
                    if (sent > 0) {
                        desyncedPackets.incrementAndGet()
                        return@repeat
                    }
                }
            }
            try {
                upstream.send(DatagramPacket(payload, payload.size, targetAddr, dstPort))
                desyncedPackets.incrementAndGet()
            } catch (_: Exception) {
            }
        }
    }

    private fun pruneIfNeeded(now: Long) {
        if (flows.size < 256) return
        flows.entries.removeIf { now >= it.value.expiresAtMs }
        if (flows.size >= 512) flows.clear()
    }

    data class Socks5UdpPacket(val dstHost: String, val dstPort: Int, val payloadOffset: Int, val rawHeader: ByteArray)

    companion object {
        private val stunDecoy2: ByteArray = hexToBytes(
            "000100642112a442d38a71c52e94b60f43e91da80006000c724d39586151326b5037566380220010437573746f6d5354554e2f312e303031002400046abc91e3802a000817c49b62d835aef1000800144e9327dab1650cf87942de16ac578339e60b74cd002500008055000431f78c4a80280004962de173"
        )

        fun shouldDropQuic(dstHost: String, dstPort: Int, payload: ByteArray): Boolean {
            if (dstPort != 443 || !isQuicInitial(payload)) return false
            if (CleanDnsService.isDiscordManagedDomain(dstHost)) return true
            val literal = CleanDnsService.parseLiteralIPv4(dstHost)
            return literal != null && CleanDnsService.isKnownDiscordEdgeIp(literal)
        }

        fun isDiscordDiscovery(payload: ByteArray): Boolean =
            payload.size in 70..80 &&
                (payload[0].toInt() and 0xFF) == 0x00 &&
                (payload[1].toInt() and 0xFF) == 0x01 &&
                (((payload[2].toInt() and 0xFF) == 0x00 && (payload[3].toInt() and 0xFF) == 0x46) || payload.size == 74)

        fun isStunPacket(payload: ByteArray): Boolean =
            payload.size >= 20 &&
                (payload[0].toInt() and 0xC0) == 0x00 &&
                (payload[4].toInt() and 0xFF) == 0x21 &&
                (payload[5].toInt() and 0xFF) == 0x12 &&
                (payload[6].toInt() and 0xFF) == 0xA4 &&
                (payload[7].toInt() and 0xFF) == 0x42

        fun isDtlsHandshake(payload: ByteArray): Boolean =
            payload.size >= 13 &&
                (payload[0].toInt() and 0xFF) == 0x16 &&
                (payload[1].toInt() and 0xFF) == 0xFE

        fun isQuicInitial(payload: ByteArray): Boolean =
            payload.size >= 1200 &&
                (payload[0].toInt() and 0x80) != 0 &&
                (payload[0].toInt() and 0x40) != 0

        fun isVoicePort(port: Int): Boolean =
            port >= 49152 || port in 19294..19344 || port == 3478 || port == 3479

        fun parseSocks5UdpHeader(data: ByteArray, length: Int): Socks5UdpPacket? {
            if (length < 10) return null
            if (data[2].toInt() != 0) return null
            val atyp = data[3].toInt() and 0xFF
            var offset = 4
            val host = when (atyp) {
                0x01 -> {
                    if (offset + 6 > length) return null
                    val addr = InetAddress.getByAddress(data.copyOfRange(offset, offset + 4)).hostAddress ?: return null
                    offset += 4
                    addr
                }
                0x04 -> {
                    if (offset + 18 > length) return null
                    val addr = InetAddress.getByAddress(data.copyOfRange(offset, offset + 16)).hostAddress ?: return null
                    offset += 16
                    addr
                }
                0x03 -> {
                    if (offset + 1 > length) return null
                    val domainLen = data[offset++].toInt() and 0xFF
                    if (domainLen == 0 || offset + domainLen + 2 > length) return null
                    val domain = String(data, offset, domainLen, Charsets.US_ASCII)
                    offset += domainLen
                    domain
                }
                else -> return null
            }
            val port = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
            offset += 2
            return Socks5UdpPacket(host, port, offset, data.copyOfRange(0, offset))
        }

        fun buildSocks5UdpHeader(address: InetAddress, port: Int): ByteArray {
            val raw = address.address
            val atyp = if (raw.size == 4) 0x01 else 0x04
            val header = ByteArray(4 + raw.size + 2)
            header[3] = atyp.toByte()
            System.arraycopy(raw, 0, header, 4, raw.size)
            header[4 + raw.size] = ((port shr 8) and 0xFF).toByte()
            header[5 + raw.size] = (port and 0xFF).toByte()
            return header
        }

        private fun hexToBytes(hex: String): ByteArray {
            val len = hex.length
            val out = ByteArray(len / 2)
            var i = 0
            while (i < len) {
                out[i / 2] = hex.substring(i, i + 2).toInt(16).toByte()
                i += 2
            }
            return out
        }
    }
}
