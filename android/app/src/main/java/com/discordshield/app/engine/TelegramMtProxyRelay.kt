package com.discordshield.app.engine

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

class TelegramMtProxyRelay(
    private val cacheDir: File?,
    private val socketProtector: ((Socket) -> Unit)? = null
) {
    data class ProxyEntry(val server: String, val port: Int, val secret: String)

    data class ClientHeader(
        val prefix: ByteArray,
        val mode: Int,
        val incoming: Cipher?,
        val outgoing: Cipher?,
        val eof: Boolean
    )

    private val active = AtomicBoolean(false)
    private val directBlocked = AtomicBoolean(false)
    private val lock = Any()
    private var candidates: List<ProxyEntry> = emptyList()
    private var nextIndex = 0
    private var primary: ProxyEntry? = null
    private var standby: ProxyEntry? = null
    private var probeJob: Job? = null
    private var currentScope: CoroutineScope? = null

    fun shouldProxyDirect(): Boolean = active.get() && directBlocked.get()

    fun startBackgroundProbe(scope: CoroutineScope, localSocksPort: Int) {
        stop()
        active.set(true)
        directBlocked.set(false)
        currentScope = scope
        probeJob = scope.launch(Dispatchers.IO) {
            val directOk = probeDirectAny()
            if (!active.get()) return@launch
            if (directOk) {
                directBlocked.set(false)
                return@launch
            }
            directBlocked.set(true)

            var list = loadCachedList()
            if (list.isEmpty()) {
                list = fetchList(localSocksPort)
                if (list.isNotEmpty()) saveCachedList(list)
            }
            if (list.isEmpty() || !active.get()) return@launch
            synchronized(lock) {
                candidates = list
                nextIndex = 0
            }
            refreshPool(dc = 2)
        }
    }

    fun stop() {
        active.set(false)
        directBlocked.set(false)
        probeJob?.cancel()
        probeJob = null
        synchronized(lock) {
            primary = null
            standby = null
        }
    }

    fun handleClientSocket(
        client: Socket,
        clientIn: InputStream,
        clientOut: OutputStream,
        targetIp: InetAddress,
        targetPort: Int
    ): Boolean {
        val dc = dcForAddress(targetIp)
        if (dc == 0) return false

        val header = try {
            client.soTimeout = 4000
            readClientHeader(clientIn)
        } catch (_: Exception) {
            return false
        } finally {
            try { client.soTimeout = 0 } catch (_: Exception) {}
        }

        if (header.eof) return true

        if (header.mode != 0) {
            val chosen = currentProxy()
            if (chosen != null) {
                try {
                    val remote = Socket()
                    remote.tcpNoDelay = true
                    socketProtector?.invoke(remote)
                    remote.connect(InetSocketAddress(chosen.server, chosen.port), 2500)
                    remote.use {
                        val secret = hexToBytes(chosen.secret)
                        val (tx, rx) = begin(it.getOutputStream(), dc, header.mode, secret)
                        relayTranslated(client, clientIn, clientOut, it, header.incoming, header.outgoing, tx, rx, chosen, dc)
                        return true
                    }
                } catch (_: Exception) {
                    rejectProxy(chosen, dc)
                }
            }
        }

        return try {
            val direct = Socket()
            direct.tcpNoDelay = true
            socketProtector?.invoke(direct)
            direct.connect(InetSocketAddress(targetIp, targetPort), 4000)
            direct.use {
                val dOut = it.getOutputStream()
                if (header.prefix.isNotEmpty()) {
                    dOut.write(header.prefix)
                    dOut.flush()
                }
                relayRaw(client, clientIn, clientOut, it)
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun currentProxy(): ProxyEntry? = synchronized(lock) { primary ?: standby }

    private fun rejectProxy(bad: ProxyEntry, dc: Int) {
        val scope = currentScope ?: return
        synchronized(lock) {
            if (primary == bad) {
                primary = standby
                standby = null
            } else if (standby == bad) {
                standby = null
            }
        }
        if (active.get()) {
            scope.launch(Dispatchers.IO) { refreshPool(dc) }
        }
    }

    private suspend fun probeDirectAny(): Boolean = coroutineScope {
        val d1 = async(Dispatchers.IO) { probeDirectDc("149.154.167.51") }
        val d2 = async(Dispatchers.IO) { probeDirectDc("149.154.167.91") }
        d1.await() || d2.await()
    }

    private fun probeDirectDc(ip: String): Boolean {
        return try {
            Socket().use { socket ->
                socket.tcpNoDelay = true
                socketProtector?.invoke(socket)
                socket.connect(InetSocketAddress(ip, 443), 2200)
                socket.soTimeout = 2200
                val out = socket.getOutputStream()
                out.write(buildReqPqPacket(System.currentTimeMillis(), includeMarker = true))
                out.flush()
                val payload = readAbridged(socket.getInputStream(), null) ?: return false
                isResPq(payload)
            }
        } catch (_: Exception) {
            false
        }
    }

    private suspend fun refreshPool(dc: Int) = coroutineScope {
        val batch = synchronized(lock) {
            if (candidates.isEmpty()) return@coroutineScope
            val count = candidates.size.coerceAtMost(18)
            val list = List(count) { i -> candidates[(nextIndex + i) % candidates.size] }
            nextIndex = (nextIndex + count) % candidates.size
            list
        }

        val sem = Semaphore(6)
        val found = mutableListOf<ProxyEntry>()
        val foundLock = Any()

        batch.map { entry ->
            async(Dispatchers.IO) {
                sem.withPermit {
                    if (!active.get()) return@withPermit
                    synchronized(foundLock) { if (found.size >= 2) return@withPermit }
                    if (probeCandidate(entry, dc)) {
                        synchronized(foundLock) {
                            if (found.size < 2) found.add(entry)
                        }
                    }
                }
            }
        }.awaitAll()

        synchronized(lock) {
            if (found.isNotEmpty()) primary = found[0]
            if (found.size > 1) standby = found[1]
        }
    }

    private fun probeCandidate(entry: ProxyEntry, dc: Int): Boolean {
        return try {
            Socket().use { socket ->
                socket.tcpNoDelay = true
                socketProtector?.invoke(socket)
                socket.connect(InetSocketAddress(entry.server, entry.port), 2400)
                socket.soTimeout = 2400
                val secret = hexToBytes(entry.secret)
                val (tx, rx) = begin(socket.getOutputStream(), dc, MODE_ABRIDGED, secret)
                val req = buildReqPqPacket(System.currentTimeMillis(), includeMarker = false)
                val encrypted = tx.update(req) ?: req
                val out = socket.getOutputStream()
                out.write(encrypted)
                out.flush()
                val reply = readAbridged(socket.getInputStream(), rx) ?: return false
                isResPq(reply)
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun relayTranslated(
        client: Socket,
        clientIn: InputStream,
        clientOut: OutputStream,
        remote: Socket,
        incoming: Cipher?,
        outgoing: Cipher?,
        tx: Cipher,
        rx: Cipher,
        chosen: ProxyEntry,
        dc: Int
    ) {
        val remIn = remote.getInputStream()
        val remOut = remote.getOutputStream()
        val done = AtomicBoolean(false)
        val delivered = AtomicInteger(0)

        val t1 = Thread({
            val buf = ByteArray(16384)
            try {
                while (!done.get()) {
                    val n = clientIn.read(buf)
                    if (n <= 0) break
                    var chunk = buf.copyOf(n)
                    if (incoming != null) chunk = incoming.update(chunk) ?: chunk
                    chunk = tx.update(chunk) ?: chunk
                    remOut.write(chunk)
                    remOut.flush()
                }
            } catch (_: Exception) {
            } finally {
                done.set(true)
                try { remote.shutdownOutput() } catch (_: Exception) {}
            }
        }, "MtRelay-C2R").apply { isDaemon = true; start() }

        val buf = ByteArray(16384)
        var initialChecked = false
        try {
            while (!done.get()) {
                remote.soTimeout = if (!initialChecked) 8000 else 0
                val n = remIn.read(buf)
                if (n <= 0) break
                var chunk = buf.copyOf(n)
                chunk = rx.update(chunk) ?: chunk
                if (outgoing != null) chunk = outgoing.update(chunk) ?: chunk
                clientOut.write(chunk)
                clientOut.flush()
                if (delivered.addAndGet(n) >= 64) initialChecked = true
            }
        } catch (_: Exception) {
        } finally {
            done.set(true)
            if (delivered.get() < 64 && active.get()) {
                rejectProxy(chosen, dc)
            }
            try { client.shutdownOutput() } catch (_: Exception) {}
            try { t1.join(500L) } catch (_: InterruptedException) {}
        }
    }

    private fun relayRaw(
        client: Socket,
        clientIn: InputStream,
        clientOut: OutputStream,
        remote: Socket
    ) {
        val remIn = remote.getInputStream()
        val remOut = remote.getOutputStream()
        val t1 = Thread({
            val buf = ByteArray(16384)
            try {
                while (true) {
                    val n = clientIn.read(buf)
                    if (n <= 0) break
                    remOut.write(buf, 0, n)
                    remOut.flush()
                }
            } catch (_: Exception) {
            } finally {
                try { remote.shutdownOutput() } catch (_: Exception) {}
            }
        }, "MtRaw-C2R").apply { isDaemon = true; start() }

        val buf = ByteArray(16384)
        try {
            while (true) {
                val n = remIn.read(buf)
                if (n <= 0) break
                clientOut.write(buf, 0, n)
                clientOut.flush()
            }
        } catch (_: Exception) {
        } finally {
            try { client.shutdownOutput() } catch (_: Exception) {}
            try { t1.join(500L) } catch (_: InterruptedException) {}
        }
    }

    private fun fetchList(localSocksPort: Int): List<ProxyEntry> {
        val proxied = if (localSocksPort > 0) tryDownloadFeed(localSocksPort) else null
        val body = proxied ?: tryDownloadFeed(0) ?: return emptyList()
        return parseList(body).shuffled()
    }

    private fun tryDownloadFeed(socksPort: Int): String? {
        var conn: HttpURLConnection? = null
        return try {
            val url = URL(FEED_URL)
            conn = (if (socksPort > 0) {
                url.openConnection(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort)))
            } else {
                url.openConnection()
            }) as HttpURLConnection
            conn.connectTimeout = 5000
            conn.readTimeout = 9000
            if (conn.responseCode !in 200..299) return null
            if (conn.contentLengthLong > MAX_FEED_BYTES) return null
            val bytes = conn.inputStream.use { it.readBytes() }
            if (bytes.size > MAX_FEED_BYTES) null else String(bytes, Charsets.UTF_8)
        } catch (_: Exception) {
            null
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }

    private fun loadCachedList(): List<ProxyEntry> {
        val file = cacheDir?.let { File(it, CACHE_FILE) } ?: return emptyList()
        if (!file.exists()) return emptyList()
        return try {
            val root = JSONObject(file.readText())
            val savedAt = root.optLong("t", 0L)
            if (System.currentTimeMillis() - savedAt > CACHE_TTL_MS) return emptyList()
            val arr = root.optJSONArray("items") ?: return emptyList()
            val out = ArrayList<ProxyEntry>(arr.length())
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val server = o.optString("s", "")
                val port = o.optInt("p", 0)
                val secret = o.optString("k", "")
                if (server.isNotBlank() && port in 1..65535 && secretRegex.matches(secret)) {
                    out.add(ProxyEntry(server, port, secret))
                }
            }
            out
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun saveCachedList(list: List<ProxyEntry>) {
        val dir = cacheDir ?: return
        try {
            if (!dir.exists()) dir.mkdirs()
            val arr = JSONArray()
            for (p in list) {
                arr.put(JSONObject().put("s", p.server).put("p", p.port).put("k", p.secret))
            }
            val root = JSONObject().put("t", System.currentTimeMillis()).put("items", arr)
            File(dir, CACHE_FILE).writeText(root.toString())
        } catch (_: Exception) {
        }
    }

    companion object {
        const val MODE_ABRIDGED = 0xEFEFEFEF.toInt()
        const val MODE_INTERMEDIATE = 0xEEEEEEEE.toInt()
        const val MODE_PADDED = 0xDDDDDDDD.toInt()
        private const val REQ_PQ_MULTI = 0xBE7E8EF1.toInt()
        private const val RES_PQ = 0x05162463
        private const val ABRIDGED_MARKER = 0xEF
        private const val FEED_URL = "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/verified.txt"
        private const val CACHE_FILE = "mtproxy_cache.json"
        private const val CACHE_TTL_MS = 24L * 60L * 60L * 1000L
        private const val MAX_CANDIDATES = 256
        private const val MAX_FEED_BYTES = 1_048_576L

        private val random = SecureRandom()
        private val secretRegex = Regex("[0-9a-f]{32}")

        private val dataCenters: Map<String, Int> = mapOf(
            "149.154.175.50" to 1, "149.154.175.51" to 1, "149.154.175.52" to -1,
            "149.154.175.53" to 1, "149.154.175.54" to 1, "149.154.175.58" to 1,
            "149.154.167.41" to 2, "149.154.167.50" to 2, "149.154.167.51" to 2,
            "149.154.167.151" to -2, "149.154.167.220" to 2, "149.154.167.222" to -2,
            "149.154.167.223" to -2, "149.154.162.123" to -2,
            "149.154.175.100" to 3, "149.154.175.101" to 3, "149.154.175.102" to -3,
            "149.154.164.250" to -4, "149.154.165.111" to -4, "149.154.166.120" to -4,
            "149.154.166.121" to -4, "149.154.167.91" to 4, "149.154.167.92" to 4,
            "149.154.167.118" to -4,
            "149.154.171.5" to 5, "91.108.56.100" to 5, "91.108.56.101" to 5,
            "91.108.56.102" to -5, "91.108.56.116" to 5, "91.108.56.126" to 5,
            "91.108.56.128" to -5, "91.108.56.130" to 5, "91.108.56.151" to -5,
            "91.108.56.156" to 5,
            "2001:b28:f23d:f001::a" to 1,
            "2001:67c:4e8:f002::a" to 2,
            "2001:b28:f23d:f003::a" to 3,
            "2001:67c:4e8:f004::a" to 4,
            "2001:b28:f23f:f005::a" to 5
        )

        private val dataCenterCanonicalV6: Map<String, Int> = mapOf(
            "2001:b28:f23d:f001:0:0:0:a" to 1,
            "2001:67c:4e8:f002:0:0:0:a" to 2,
            "2001:b28:f23d:f003:0:0:0:a" to 3,
            "2001:67c:4e8:f004:0:0:0:a" to 4,
            "2001:b28:f23f:f005:0:0:0:a" to 5
        )

        fun dcForAddress(address: InetAddress?): Int {
            val host = address?.hostAddress?.lowercase(Locale.US) ?: return 0
            dataCenters[host]?.let { return it }
            return dataCenterCanonicalV6[host] ?: 0
        }

        fun isTelegramPort(port: Int): Boolean = port == 443 || port == 80 || port == 5222 || port == 4927

        fun parseLine(line: String): ProxyEntry? {
            if (line.length > 1024 || '#' in line) return null
            val query = when {
                line.startsWith("tg://proxy?", ignoreCase = true) ||
                    line.startsWith("https://t.me/proxy?", ignoreCase = true) -> line.substringAfter('?')
                else -> return null
            }
            var server: String? = null
            var port = 0
            var secret: String? = null
            val parts = query.split('&')
            if (parts.size != 3) return null
            for (part in parts) {
                val eq = part.indexOf('=')
                if (eq <= 0) return null
                val k = part.substring(0, eq).lowercase(Locale.US)
                val v = part.substring(eq + 1).trim()
                when (k) {
                    "server" -> server = v.lowercase(Locale.US)
                    "port" -> port = v.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
                    "secret" -> secret = v.lowercase(Locale.US)
                    else -> return null
                }
            }
            if (server == null || secret == null || port == 0) return null
            if (!secretRegex.matches(secret)) return null
            if (!isValidPublicIpv4(server)) return null
            if (dataCenters.containsKey(server)) return null
            return ProxyEntry(server, port, secret)
        }

        fun parseList(text: String): List<ProxyEntry> =
            text.removePrefix("\uFEFF").lineSequence()
                .mapNotNull { parseLine(it.trim()) }
                .distinctBy { it.server }
                .take(MAX_CANDIDATES)
                .toList()

        private fun isValidPublicIpv4(host: String): Boolean {
            val parts = host.split('.')
            if (parts.size != 4) return false
            val oct = parts.map { p ->
                val v = p.toIntOrNull() ?: return false
                if (v !in 0..255 || v.toString() != p) return false
                v
            }
            return oct[0] in 1..223 && oct[0] != 10 && oct[0] != 127 &&
                !(oct[0] == 169 && oct[1] == 254) &&
                !(oct[0] == 172 && oct[1] in 16..31) &&
                !(oct[0] == 192 && oct[1] == 168) &&
                !(oct[0] == 100 && oct[1] in 64..127)
        }

        fun readClientHeader(src: InputStream): ClientHeader {
            val buf = ByteArray(64)
            if (!readExact(src, buf, 0, 1)) return ClientHeader(ByteArray(0), 0, null, null, eof = true)
            if ((buf[0].toInt() and 0xFF) == ABRIDGED_MARKER) {
                return ClientHeader(buf.copyOf(1), MODE_ABRIDGED, null, null, eof = false)
            }
            if (!readExact(src, buf, 1, 3)) return ClientHeader(buf.copyOf(1), 0, null, null, eof = true)
            if ((buf[0].toInt() == 0x16 && buf[1].toInt() == 0x03) || isHttpPrefix(buf)) {
                return ClientHeader(buf.copyOf(4), 0, null, null, eof = false)
            }
            val tag = ByteBuffer.wrap(buf, 0, 4).order(ByteOrder.LITTLE_ENDIAN).int
            if (tag == MODE_INTERMEDIATE || tag == MODE_PADDED) {
                return ClientHeader(buf.copyOf(4), tag, null, null, eof = false)
            }
            if (!readExact(src, buf, 4, 60)) return ClientHeader(buf.copyOf(4), 0, null, null, eof = true)
            val (incoming, outgoing) = createStreams(buf, null)
            val decoded = incoming.update(buf) ?: buf.copyOf()
            val innerTag = ByteBuffer.wrap(decoded, 56, 4).order(ByteOrder.LITTLE_ENDIAN).int
            return if (innerTag == MODE_ABRIDGED || innerTag == MODE_INTERMEDIATE || innerTag == MODE_PADDED) {
                ClientHeader(buf, innerTag, incoming, outgoing, eof = false)
            } else {
                ClientHeader(buf, 0, null, null, eof = false)
            }
        }

        fun buildBeginHeader(dc: Int, mode: Int, secret: ByteArray): Triple<ByteArray, Cipher, Cipher> {
            val header = ByteArray(64)
            while (true) {
                random.nextBytes(header)
                if ((header[0].toInt() and 0xFF) == ABRIDGED_MARKER) continue
                if (ByteBuffer.wrap(header, 4, 4).order(ByteOrder.LITTLE_ENDIAN).int == 0) continue
                if (isForbiddenStart(header)) continue
                break
            }
            val bb = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
            bb.putInt(56, mode)
            bb.putShort(60, dc.toShort())
            val (tx, rx) = createStreams(header, secret)
            val encoded = tx.update(header) ?: header.copyOf()
            System.arraycopy(encoded, 56, header, 56, 8)
            return Triple(header, tx, rx)
        }

        fun begin(dst: OutputStream, dc: Int, mode: Int, secret: ByteArray): Pair<Cipher, Cipher> {
            val (header, tx, rx) = buildBeginHeader(dc, mode, secret)
            dst.write(header)
            dst.flush()
            return tx to rx
        }

        private fun createStreams(header: ByteArray, secret: ByteArray?): Pair<Cipher, Cipher> {
            val forward = header.copyOfRange(8, 56)
            val reverse = ByteArray(48) { i -> header[55 - i] }
            return createSingleStream(forward, secret) to createSingleStream(reverse, secret)
        }

        private fun createSingleStream(seed: ByteArray, secret: ByteArray?): Cipher {
            val key = if (secret != null && secret.isNotEmpty()) {
                val md = MessageDigest.getInstance("SHA-256")
                md.update(seed, 0, 32)
                md.update(secret)
                md.digest()
            } else {
                seed.copyOfRange(0, 32)
            }
            val iv = seed.copyOfRange(32, 48)
            return Cipher.getInstance("AES/CTR/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
            }
        }

        private fun isHttpPrefix(b: ByteArray): Boolean {
            val s = String(b, 0, 4, Charsets.US_ASCII)
            return s == "GET " || s == "POST" || s == "HEAD" || s == "OPTI" || s == "PUT "
        }

        private fun isForbiddenStart(b: ByteArray): Boolean {
            val s = String(b, 0, 4, Charsets.US_ASCII)
            if (s == "HEAD" || s == "POST" || s == "GET " || s == "OPTI") return true
            val v = ByteBuffer.wrap(b, 0, 4).order(ByteOrder.LITTLE_ENDIAN).int
            if (v == MODE_INTERMEDIATE || v == MODE_PADDED) return true
            return b[0].toInt() == 0x16 && b[1].toInt() == 0x03 && b[2].toInt() == 0x01 && b[3].toInt() == 0x02
        }

        fun buildReqPqPacket(nowMs: Long, includeMarker: Boolean): ByteArray {
            val body = ByteBuffer.allocate(40).order(ByteOrder.LITTLE_ENDIAN)
            body.putLong(0L)
            body.putLong(((nowMs / 1000L) shl 32) or (((nowMs % 1000L) * 4_000_000L) and 0xFFFFFFFCL))
            body.putInt(20)
            body.putInt(REQ_PQ_MULTI)
            body.put(ByteArray(16).also(random::nextBytes))
            val prefix = if (includeMarker) {
                byteArrayOf(ABRIDGED_MARKER.toByte(), (body.capacity() / 4).toByte())
            } else {
                byteArrayOf((body.capacity() / 4).toByte())
            }
            return prefix + body.array()
        }

        fun isResPq(payload: ByteArray): Boolean {
            if (payload.size < 24) return false
            return ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN).getInt(20) == RES_PQ
        }

        private fun readAbridged(input: InputStream, cipher: Cipher?): ByteArray? {
            val b = ByteArray(1)
            if (!readExact(input, b, 0, 1)) return null
            val first = (cipher?.update(b) ?: b)[0].toInt() and 0xFF
            var words = first
            if (words == 0x7F) {
                val ext = ByteArray(3)
                if (!readExact(input, ext, 0, 3)) return null
                val dec = cipher?.update(ext) ?: ext
                words = (dec[0].toInt() and 0xFF) or
                    ((dec[1].toInt() and 0xFF) shl 8) or
                    ((dec[2].toInt() and 0xFF) shl 16)
            }
            val len = words * 4
            if (len <= 0 || len > 4096) return null
            val payload = ByteArray(len)
            if (!readExact(input, payload, 0, len)) return null
            return cipher?.update(payload) ?: payload
        }

        private fun readExact(input: InputStream, buf: ByteArray, offset: Int, count: Int): Boolean {
            var read = 0
            while (read < count) {
                val n = input.read(buf, offset + read, count - read)
                if (n < 0) return false
                read += n
            }
            return true
        }

        private fun hexToBytes(hex: String): ByteArray {
            val out = ByteArray(hex.length / 2)
            for (i in out.indices) {
                out[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
            return out
        }
    }
}
