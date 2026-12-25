package com.discordshield.app.engine

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class CleanDnsService(
    private val socketProtector: ((Socket) -> Unit)? = null,
    private val datagramProtector: ((DatagramSocket) -> Unit)? = null
) {
    private data class CacheEntry(val ips: List<Inet4Address>, val expiresAtMs: Long)

    private val cache = ConcurrentHashMap<String, CacheEntry>()
    private val inFlight = ConcurrentHashMap<String, CompletableDeferred<List<Inet4Address>>>()
    private val dohResolutionCount = AtomicLong(0L)
    private val edgeFallbackCount = AtomicLong(0L)
    private val queryIdSeq = AtomicInteger(1)
    private val edgeRoundRobin = AtomicInteger(0)

    @Volatile
    var lastDohSummary: String = "pending"
        private set

    fun dohCount(): Long = dohResolutionCount.get()
    fun edgeCount(): Long = edgeFallbackCount.get()

    fun clearCache() {
        cache.clear()
        inFlight.clear()
    }

    fun getCachedIPv4(host: String): Inet4Address? {
        val normalized = host.trim().trimEnd('.').lowercase(Locale.US)
        if (normalized.isEmpty()) return null
        val entry = cache[normalized] ?: return null
        if (entry.expiresAtMs <= System.currentTimeMillis()) return null
        return entry.ips.firstOrNull()
    }

    suspend fun resolveIPv4Candidates(host: String, backendSocksPort: Int): List<Inet4Address> {
        val normalized = host.trim().trimEnd('.').lowercase(Locale.US)
        if (normalized.isEmpty()) return emptyList()

        parseLiteralIPv4(normalized)?.let { ip ->
            return if (!isPoisonedOrInvalidIPv4(ip)) listOf(ip) else emptyList()
        }

        val now = System.currentTimeMillis()
        cache[normalized]?.let { cached ->
            if (cached.expiresAtMs > now) return cached.ips
        }

        val mine = CompletableDeferred<List<Inet4Address>>()
        val existing = inFlight.putIfAbsent(normalized, mine)
        if (existing != null) {
            return existing.await()
        }

        return try {
            val isDiscord = isDiscordManagedDomain(normalized)
            val resolved = if (isDiscord) {
                resolveDiscordDomain(normalized, backendSocksPort)
            } else {
                resolveGeneralDomain(normalized, backendSocksPort)
            }

            val finalResult = if (resolved.isNotEmpty()) {
                dohResolutionCount.incrementAndGet()
                val enriched = mergeWithEdgeFallbacks(normalized, resolved)
                cache[normalized] = CacheEntry(enriched, System.currentTimeMillis() + 600_000L)
                enriched
            } else {
                val fallback = getFallbackPool(normalized)
                if (fallback.isNotEmpty()) {
                    edgeFallbackCount.incrementAndGet()
                    lastDohSummary = "edge-fallback"
                    cache[normalized] = CacheEntry(fallback, System.currentTimeMillis() + 30_000L)
                    fallback
                } else {
                    lastDohSummary = "failed"
                    emptyList()
                }
            }
            mine.complete(finalResult)
            finalResult
        } catch (t: Throwable) {
            mine.complete(emptyList())
            throw t
        } finally {
            inFlight.remove(normalized, mine)
        }
    }

    fun reportIpFailure(host: String, failed: Inet4Address) {
        val normalized = host.trim().trimEnd('.').lowercase(Locale.US)
        val entry = cache[normalized] ?: return
        if (entry.ips.size <= 1) {
            if (entry.ips.firstOrNull() == failed) cache.remove(normalized)
            return
        }
        val rotated = entry.ips.filter { it != failed } + failed
        cache[normalized] = entry.copy(ips = rotated)
    }

    private suspend fun resolveGeneralDomain(host: String, backendSocksPort: Int): List<Inet4Address> {
        val txId = nextTxId()
        val query = buildDnsQuery(host, txId)

        val wave1 = mutableListOf<suspend ((Closeable) -> Unit) -> List<Inet4Address>>()
        wave1.add { querySystemDns(host) }
        for ((ip, port) in generalUdpResolvers) {
            wave1.add { reg -> queryUdpResolver(ip, port, query, txId, reg) }
        }
        for (endpoint in directDohEndpoints) {
            wave1.add { reg -> querySingleDoh(endpoint, query, Proxy.NO_PROXY, reg) }
        }

        val first = raceResolversWithCloseables(1600L, wave1)
        if (first.isNotEmpty()) return first

        if (backendSocksPort > 0) {
            val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", backendSocksPort))
            val wave2 = mutableListOf<suspend ((Closeable) -> Unit) -> List<Inet4Address>>()
            for (endpoint in proxiedDohEndpoints) {
                wave2.add { reg -> querySingleDoh(endpoint, query, proxy, reg) }
            }
            for ((ip, port) in publicTcpResolvers) {
                wave2.add { reg -> queryTcpResolver(ip, port, query, txId, reg) }
            }
            return raceResolversWithCloseables(2200L, wave2)
        }
        return emptyList()
    }

    private suspend fun resolveDiscordDomain(host: String, backendSocksPort: Int): List<Inet4Address> {
        val txId = nextTxId()
        val query = buildDnsQuery(host, txId)

        val racers = mutableListOf<suspend ((Closeable) -> Unit) -> List<Inet4Address>>()
        for ((ip, port) in discordUdpResolvers) {
            racers.add { reg -> queryUdpResolver(ip, port, query, txId, reg) }
        }
        for ((ip, port) in publicTcpResolvers) {
            racers.add { reg -> queryTcpResolver(ip, port, query, txId, reg) }
        }
        for (endpoint in directDohEndpoints) {
            racers.add { reg -> querySingleDoh(endpoint, query, Proxy.NO_PROXY, reg) }
        }
        if (backendSocksPort > 0) {
            val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", backendSocksPort))
            for (endpoint in proxiedDohEndpoints) {
                racers.add { reg -> querySingleDoh(endpoint, query, proxy, reg) }
            }
        }
        return raceResolversWithCloseables(2800L, racers)
    }

    private fun nextTxId(): Int = (queryIdSeq.getAndIncrement() and 0xFFFF) or 1

    private fun querySystemDns(host: String): List<Inet4Address> {
        return try {
            val addresses = InetAddress.getAllByName(host)
            val parsed = mutableListOf<Inet4Address>()
            for (addr in addresses) {
                if (addr is Inet4Address && !isPoisonedOrInvalidIPv4(addr) && !parsed.contains(addr)) {
                    parsed.add(addr)
                    if (parsed.size >= 8) break
                }
            }
            if (parsed.isNotEmpty() && (lastDohSummary == "pending" || lastDohSummary == "failed" || lastDohSummary == "edge-fallback")) {
                lastDohSummary = "sys-dns"
            }
            parsed
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun queryUdpResolver(
        ip: String,
        port: Int,
        query: ByteArray,
        expectedId: Int,
        registerCloseable: ((Closeable) -> Unit)?
    ): List<Inet4Address> {
        return try {
            DatagramSocket().use { socket ->
                registerCloseable?.invoke(socket)
                datagramProtector?.invoke(socket)
                socket.soTimeout = 1200
                val addr = InetAddress.getByName(ip)
                socket.send(DatagramPacket(query, query.size, addr, port))
                val buf = ByteArray(1500)
                val reply = DatagramPacket(buf, buf.size)
                socket.receive(reply)
                if (reply.address.hostAddress != ip) return emptyList()
                val parsed = parseCleanIPv4List(buf.copyOf(reply.length), expectedId)
                if (parsed.isNotEmpty()) lastDohSummary = "dns ($ip:$port)"
                parsed
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun queryTcpResolver(
        ip: String,
        port: Int,
        query: ByteArray,
        expectedId: Int,
        registerCloseable: ((Closeable) -> Unit)?
    ): List<Inet4Address> {
        return try {
            Socket().use { socket ->
                registerCloseable?.invoke(socket)
                socketProtector?.invoke(socket)
                socket.connect(InetSocketAddress(ip, port), 1200)
                socket.soTimeout = 1200
                val out = socket.getOutputStream()
                out.write(byteArrayOf(((query.size shr 8) and 0xFF).toByte(), (query.size and 0xFF).toByte()))
                out.write(query)
                out.flush()
                val input = DataInputStream(socket.getInputStream())
                val msgLen = input.readUnsignedShort()
                if (msgLen !in 12..4096) return emptyList()
                val body = ByteArray(msgLen)
                input.readFully(body)
                val parsed = parseCleanIPv4List(body, expectedId)
                if (parsed.isNotEmpty()) lastDohSummary = "dns-tcp ($ip:$port)"
                parsed
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun querySingleDoh(
        endpoint: String,
        query: ByteArray,
        proxy: Proxy,
        registerCloseable: ((Closeable) -> Unit)?
    ): List<Inet4Address> {
        var conn: HttpURLConnection? = null
        return try {
            val opened = (if (proxy == Proxy.NO_PROXY) {
                URL(endpoint).openConnection()
            } else {
                URL(endpoint).openConnection(proxy)
            }) as HttpURLConnection
            conn = opened
            registerCloseable?.invoke(Closeable {
                try { opened.disconnect() } catch (_: Exception) {}
            })
            opened.requestMethod = "POST"
            opened.connectTimeout = 1800
            opened.readTimeout = 1800
            opened.doOutput = true
            opened.setRequestProperty("Accept", "application/dns-message")
            opened.setRequestProperty("Content-Type", "application/dns-message")
            opened.outputStream.use { it.write(query) }
            val code = opened.responseCode
            if (code !in 200..299) {
                return emptyList()
            }
            val body = opened.inputStream.use { it.readBytes() }
            val parsed = parseCleanIPv4List(body, expectedId = null)
            if (parsed.isNotEmpty()) {
                lastDohSummary = "ok (${URL(endpoint).host})"
            }
            parsed
        } catch (_: Exception) {
            emptyList()
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }

    private fun mergeWithEdgeFallbacks(host: String, resolved: List<Inet4Address>): List<Inet4Address> {
        val pool = getFallbackPool(host)
        if (pool.isEmpty()) return resolved
        val merged = ArrayList<Inet4Address>(resolved.size + 3)
        merged.addAll(resolved)
        var added = 0
        for (ip in pool) {
            if (!merged.contains(ip)) {
                merged.add(ip)
                added++
                if (added >= 3) break
            }
        }
        return merged
    }

    fun getFallbackPool(host: String): List<Inet4Address> {
        val normalized = host.trim().trimEnd('.').lowercase(Locale.US)
        val raw = when {
            matchesAny(normalized, staticDomains) -> staticIps
            matchesAny(normalized, staticEdgeDomains) -> staticEdgeIps
            matchesAny(normalized, updaterGcpDomains) -> updaterGcpIps
            matchesAny(normalized, legacyDlDomains) -> legacyDlIps
            matchesAny(normalized, gatewayDomains) -> gatewayEdgeIps
            matchesAny(normalized, cdnDomains) -> cdnEdgeIps
            matchesAny(normalized, mediaDomains) -> mediaEdgeIps
            matchesAny(normalized, edgeDomains) -> cloudflareEdgeIps
            else -> return emptyList()
        }
        val start = ((edgeRoundRobin.getAndIncrement() and 0x7FFFFFFF) % raw.size)
        return List(raw.size) { i ->
            InetAddress.getByName(raw[(start + i) % raw.size]) as Inet4Address
        }
    }

    internal suspend fun raceResolvers(
        timeoutMs: Long,
        resolvers: List<suspend () -> List<Inet4Address>>
    ): List<Inet4Address> = raceResolversWithCloseables(
        timeoutMs,
        resolvers.map { fn -> { _ -> fn() } }
    )

    private suspend fun raceResolversWithCloseables(
        timeoutMs: Long,
        resolvers: List<suspend ((Closeable) -> Unit) -> List<Inet4Address>>
    ): List<Inet4Address> {
        if (resolvers.isEmpty()) return emptyList()
        val closeables = CopyOnWriteArrayList<Closeable>()
        try {
            return withTimeoutOrNull(timeoutMs) {
                coroutineScope {
                    val winner = CompletableDeferred<List<Inet4Address>>()
                    val remaining = AtomicInteger(resolvers.size)
                    val jobs = resolvers.map { resolver ->
                        launch(Dispatchers.IO) {
                            val result = try {
                                resolver { c -> closeables.add(c) }
                            } catch (_: CancellationException) {
                                emptyList()
                            } catch (_: Exception) {
                                emptyList()
                            }
                            if (result.isNotEmpty()) {
                                winner.complete(result)
                            } else if (remaining.decrementAndGet() == 0) {
                                winner.complete(emptyList())
                            }
                        }
                    }
                    val chosen = winner.await()
                    closeAllQuietly(closeables)
                    jobs.forEach { it.cancel() }
                    chosen
                }
            } ?: emptyList()
        } finally {
            closeAllQuietly(closeables)
        }
    }

    private fun closeAllQuietly(closeables: CopyOnWriteArrayList<Closeable>) {
        for (c in closeables) {
            try { c.close() } catch (_: Exception) {}
        }
        closeables.clear()
    }

    companion object {
        private val gatewayDomains = arrayOf("gateway.discord.gg")
        private val cdnDomains = arrayOf("cdn.discordapp.com")
        private val mediaDomains = arrayOf(
            "media.discordapp.net",
            "images-ext-1.discordapp.net",
            "images-ext-2.discordapp.net"
        )
        private val staticDomains = arrayOf("static.discord.com")
        private val staticEdgeDomains = arrayOf("static-edge.discord.com")
        private val updaterGcpDomains = arrayOf("dl2.discordapp.net", "stable.dl2.discordapp.net")
        private val legacyDlDomains = arrayOf("dl.discordapp.net")
        private val edgeDomains = arrayOf(
            "discord.com", "discord.gg", "discordapp.com", "status.discord.com",
            "latency.discord.media", "discordcdn.com", "discord.co", "discord.gift",
            "discord.new", "discord.design", "discord.dev", "discordstatus.com",
            "dis.gd", "inv.wtf", "discordsays.com"
        )

        private val managedDomains = arrayOf(
            "discord.com", "discord.gg", "discordapp.com", "discordapp.net",
            "discord.media", "discordcdn.com", "discord.co", "discord.gift",
            "discord.gifts", "discord.app", "discord.new", "discord.design",
            "discord.dev", "discord.status", "discord.store", "discordstatus.com",
            "discord-activities.com", "discordactivities.com", "discordmerch.com",
            "discordpartygames.com", "discordsays.com", "discordsez.com",
            "discord.tools", "discordvibeapps.com", "dis.gd", "inv.wtf",
            "cloudflare-ech.com", "sentry.io", "sentry-cdn.com",
            "discord-attachments-uploads-prd.storage.googleapis.com",
            "telegram.org", "t.me", "telegram.me", "telegra.ph",
            "telesco.pe", "tdesktop.com", "cdn-telegram.org", "tx.me", "tg.dev"
        )

        private val gatewayEdgeIps = arrayOf(
            "162.159.135.234", "162.159.136.234", "162.159.134.234",
            "162.159.130.234", "162.159.133.234"
        )
        private val cdnEdgeIps = arrayOf(
            "162.159.130.233", "162.159.133.233", "162.159.134.233",
            "162.159.135.233", "162.159.129.233"
        )
        private val mediaEdgeIps = arrayOf(
            "162.159.129.232", "162.159.130.232", "162.159.128.232",
            "162.159.133.232", "162.159.134.232"
        )
        private val cloudflareEdgeIps = arrayOf(
            "162.159.135.232", "162.159.136.232", "162.159.137.232",
            "162.159.138.232", "162.159.128.233", "162.159.129.233",
            "162.159.130.233", "162.159.133.233", "162.159.134.233"
        )
        private val staticIps = arrayOf("34.54.86.23")
        private val staticEdgeIps = arrayOf("34.126.224.98")
        private val updaterGcpIps = arrayOf("34.126.226.51")
        private val legacyDlIps = arrayOf("104.18.48.115", "104.18.52.172")

        private val generalUdpResolvers = listOf(
            "1.1.1.1" to 53,
            "8.8.8.8" to 53,
            "9.9.9.9" to 53,
            "77.88.8.8" to 1253,
            "94.140.14.14" to 5353,
            "208.67.220.220" to 443,
            "208.67.222.222" to 5353
        )

        private val discordUdpResolvers = listOf(
            "77.88.8.8" to 1253,
            "77.88.8.1" to 1253,
            "94.140.14.14" to 5353,
            "208.67.222.222" to 5353,
            "208.67.220.220" to 443,
            "208.67.222.222" to 443,
            "1.1.1.1" to 53,
            "8.8.8.8" to 53
        )

        private val publicTcpResolvers = listOf(
            "94.140.14.14" to 5353,
            "77.88.8.8" to 1253,
            "1.1.1.1" to 53,
            "8.8.8.8" to 53
        )

        private val directDohEndpoints = listOf(
            "https://1.1.1.1/dns-query",
            "https://8.8.8.8/dns-query",
            "https://1.0.0.1/dns-query",
            "https://9.9.9.9/dns-query",
            "https://94.140.14.14/dns-query",
            "https://[2606:4700:4700::1111]/dns-query",
            "https://[2001:4860:4860::8888]/dns-query"
        )

        private val proxiedDohEndpoints = listOf(
            "https://1.1.1.1/dns-query",
            "https://1.0.0.1/dns-query",
            "https://8.8.8.8/dns-query",
            "https://8.8.4.4/dns-query",
            "https://9.9.9.9/dns-query",
            "https://94.140.14.14/dns-query"
        )

        private val turkTelekomBlockV6 = byteArrayOf(
            0x2a, 0x01, 0x03, 0x58, 0x40, 0x14, 0x0a, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03
        )

        fun isDiscordManagedDomain(host: String): Boolean {
            val normalized = host.trim().trimEnd('.').lowercase(Locale.US)
            return normalized.isNotEmpty() && matchesAny(normalized, managedDomains)
        }

        fun isKnownDiscordEdgeIp(address: InetAddress): Boolean {
            if (address !is Inet4Address) return false
            val b = address.address
            if (b.size != 4) return false
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF
            val b2 = b[2].toInt() and 0xFF
            val b3 = b[3].toInt() and 0xFF
            return when {
                b0 == 162 && b1 == 159 && b2 in 128..143 -> true
                b0 == 34 && b1 == 54 && b2 == 86 && b3 == 23 -> true
                b0 == 34 && b1 == 126 && b2 == 224 && b3 == 98 -> true
                b0 == 34 && b1 == 126 && b2 == 226 && b3 == 51 -> true
                b0 == 104 && b1 == 18 && b2 == 48 && b3 == 115 -> true
                b0 == 104 && b1 == 18 && b2 == 52 && b3 == 172 -> true
                else -> false
            }
        }

        private fun matchesAny(host: String, domains: Array<String>): Boolean {
            for (d in domains) {
                if (host == d || host.endsWith(".$d")) return true
            }
            return false
        }

        fun isKnownIspBlockIp(address: InetAddress): Boolean {
            if (address is Inet6Address) {
                return address.address.contentEquals(turkTelekomBlockV6)
            }
            val b = address.address
            if (b.size != 4) return false
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF
            val b2 = b[2].toInt() and 0xFF
            val b3 = b[3].toInt() and 0xFF
            if (b0 == 195 && b1 == 175 && b2 == 254 && (b3 == 2 || b3 == 3)) return true
            if (b0 == 10 && b1 == 10 && b2 == 34 && b3 in 34..36) return true
            return false
        }

        fun isPoisonedOrInvalidIPv4(address: InetAddress): Boolean {
            if (address !is Inet4Address) return true
            val b = address.address
            if (b.size != 4) return true
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF
            val b2 = b[2].toInt() and 0xFF
            val b3 = b[3].toInt() and 0xFF
            return when {
                b0 == 0 || b0 == 10 || b0 == 127 || b0 >= 224 -> true
                b0 == 100 && b1 in 64..127 -> true
                b0 == 169 && b1 == 254 -> true
                b0 == 172 && b1 in 16..31 -> true
                b0 == 192 && b1 == 0 && (b2 == 0 || b2 == 2) -> true
                b0 == 192 && b1 == 168 -> true
                b0 == 195 && b1 == 175 && b2 == 254 && (b3 == 2 || b3 == 3) -> true
                b0 == 198 && (b1 == 18 || b1 == 19) -> true
                b0 == 198 && b1 == 51 && b2 == 100 -> true
                b0 == 203 && b1 == 0 && b2 == 113 -> true
                else -> false
            }
        }

        fun parseLiteralIPv4(text: String): Inet4Address? {
            val parts = text.split('.')
            if (parts.size != 4) return null
            val bytes = ByteArray(4)
            for (i in 0 until 4) {
                val v = parts[i].toIntOrNull() ?: return null
                if (v !in 0..255) return null
                bytes[i] = v.toByte()
            }
            return InetAddress.getByAddress(bytes) as Inet4Address
        }

        fun buildDnsQuery(host: String, id: Int): ByteArray {
            val labels = host.trim().trimEnd('.').split('.')
            val out = ByteArrayOutputStream(64)
            out.write((id shr 8) and 0xFF)
            out.write(id and 0xFF)
            out.write(byteArrayOf(0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
            for (label in labels) {
                val bytes = label.toByteArray(Charsets.US_ASCII)
                out.write(bytes.size)
                out.write(bytes)
            }
            out.write(byteArrayOf(0x00, 0x00, 0x01, 0x00, 0x01))
            return out.toByteArray()
        }

        data class DnsQuestion(
            val txId: Int,
            val qname: String,
            val qtype: Int,
            val qclass: Int,
            val endOffset: Int
        )

        fun tryExtractQuestion(packet: ByteArray): DnsQuestion? {
            if (packet.size < 17) return null
            val flags = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
            if ((flags and 0x8000) != 0) return null
            val qdCount = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
            if (qdCount != 1) return null
            val txId = ((packet[0].toInt() and 0xFF) shl 8) or (packet[1].toInt() and 0xFF)
            var offset = 12
            val name = StringBuilder(64)
            var jumps = 0
            while (true) {
                if (offset >= packet.size || jumps++ > 64) return null
                val len = packet[offset++].toInt() and 0xFF
                if (len == 0) break
                if ((len and 0xC0) != 0 || offset + len > packet.size) return null
                if (name.isNotEmpty()) name.append('.')
                name.append(String(packet, offset, len, Charsets.US_ASCII))
                offset += len
            }
            if (offset + 4 > packet.size || name.isEmpty()) return null
            val qtype = ((packet[offset].toInt() and 0xFF) shl 8) or (packet[offset + 1].toInt() and 0xFF)
            val qclass = ((packet[offset + 2].toInt() and 0xFF) shl 8) or (packet[offset + 3].toInt() and 0xFF)
            return DnsQuestion(txId, name.toString(), qtype, qclass, offset + 4)
        }

        fun buildDnsResponse(query: ByteArray, ips: List<Inet4Address>, emptyNoError: Boolean = false): ByteArray? {
            val q = tryExtractQuestion(query) ?: return null
            val filtered = if (!emptyNoError && q.qtype == 1 && q.qclass == 1) {
                ips.filter { !isPoisonedOrInvalidIPv4(it) }.take(8)
            } else {
                emptyList()
            }
            val out = ByteArrayOutputStream(q.endOffset + filtered.size * 16)
            out.write((q.txId shr 8) and 0xFF)
            out.write(q.txId and 0xFF)
            val rd = (query[2].toInt() and 0x01) != 0
            out.write(0x80 or if (rd) 0x01 else 0x00)
            out.write(0x80)
            out.write(byteArrayOf(0x00, 0x01))
            out.write((filtered.size shr 8) and 0xFF)
            out.write(filtered.size and 0xFF)
            out.write(byteArrayOf(0x00, 0x00, 0x00, 0x00))
            out.write(query, 12, q.endOffset - 12)
            for (ip in filtered) {
                out.write(byteArrayOf(0xC0.toByte(), 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04))
                out.write(ip.address)
            }
            return out.toByteArray()
        }

        fun parseCleanIPv4List(packet: ByteArray, expectedId: Int? = null): List<Inet4Address> {
            if (packet.size < 12) return emptyList()
            if (expectedId != null) {
                val id = ((packet[0].toInt() and 0xFF) shl 8) or (packet[1].toInt() and 0xFF)
                if (id != expectedId) return emptyList()
            }
            val flags = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
            if ((flags and 0x8000) == 0 || (flags and 0x000F) != 0) return emptyList()
            val qdCount = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
            val anCount = ((packet[6].toInt() and 0xFF) shl 8) or (packet[7].toInt() and 0xFF)
            if (anCount == 0) return emptyList()

            var offset = 12
            repeat(qdCount) {
                offset = skipName(packet, offset)
                if (offset < 0 || offset + 4 > packet.size) return emptyList()
                offset += 4
            }

            val results = mutableListOf<Inet4Address>()
            repeat(anCount) {
                offset = skipName(packet, offset)
                if (offset < 0 || offset + 10 > packet.size) return results
                val type = ((packet[offset].toInt() and 0xFF) shl 8) or (packet[offset + 1].toInt() and 0xFF)
                val cls = ((packet[offset + 2].toInt() and 0xFF) shl 8) or (packet[offset + 3].toInt() and 0xFF)
                val rdLen = ((packet[offset + 8].toInt() and 0xFF) shl 8) or (packet[offset + 9].toInt() and 0xFF)
                offset += 10
                if (offset + rdLen > packet.size) return results
                if (type == 1 && cls == 1 && rdLen == 4) {
                    val ip = InetAddress.getByAddress(packet.copyOfRange(offset, offset + 4)) as Inet4Address
                    if (!isPoisonedOrInvalidIPv4(ip) && !results.contains(ip)) {
                        results.add(ip)
                        if (results.size >= 8) return results
                    }
                }
                offset += rdLen
            }
            return results
        }

        private fun skipName(packet: ByteArray, start: Int): Int {
            var offset = start
            while (true) {
                if (offset >= packet.size) return -1
                val b = packet[offset].toInt() and 0xFF
                if (b == 0) return offset + 1
                val marker = b and 0xC0
                if (marker == 0xC0) {
                    if (offset + 2 > packet.size) return -1
                    return offset + 2
                }
                if (marker != 0) return -1
                offset += 1 + b
                if (offset > packet.size) return -1
            }
        }
    }
}
