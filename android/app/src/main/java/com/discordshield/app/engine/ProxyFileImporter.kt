package com.discordshield.app.engine

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.Locale
import java.util.zip.GZIPInputStream

data class ImportedProxyEntry(
    val label: String,
    val protocolLabel: String,
    val uriOrJson: String
)

data class ImportedProxyResult(
    val entries: List<ImportedProxyEntry>,
    val sourceName: String
)

object ProxyFileImporter {
    const val MAX_FILE_BYTES = 2 * 1024 * 1024

    private const val NPVT_LOCKED_MESSAGE =
        "Encrypted .npvt files are locked to NapsternetV and cannot be read by other apps. Export or import an unlocked .json, .txt, .yaml, .sub file, or a vless:// / vmess:// / trojan:// / ss:// link."

    private const val LOCKED_TUNNEL_MESSAGE =
        "Encrypted tunnel config files are locked to their original app. Import an unlocked .json, .txt, .yaml, .sub file, or a proxy URI link."

    private const val BINARY_UNSUPPORTED_MESSAGE =
        "Unsupported binary file. Import a plain-text proxy file (.json, .txt, .yaml, .yml, .conf, .sub) or URI link."

    private const val NOT_FOUND_MESSAGE =
        "No supported proxy config found. Use .json (Xray/Sing-box), .yaml/.yml (Clash), .txt/.sub/.conf (URIs or Base64), or a proxy URI link."

    private val NPVT_EXTENSIONS = setOf(".npvt", ".npvs", ".npv4")
    private val LOCKED_EXTENSIONS = setOf(".ehi", ".hc", ".hat", ".dark", ".sip")
    private val SINGBOX_PROXY_TYPES = setOf("vless", "vmess", "trojan", "shadowsocks", "socks", "http")
    private val NON_PROXY_XRAY_PROTOCOLS = setOf("freedom", "blackhole", "dns", "loopback")

    private val PROXY_URI_REGEX = Regex("(?i)\\b(?:vless|vmess|trojan|ss|socks5|socks)://[^\\s<>\"'`]+")
    private val HTTP_URI_REGEX = Regex("(?i)\\bhttps?://[^\\s<>\"'`]+")
    private val BASE64_CHARS_REGEX = Regex("^[A-Za-z0-9+/=_-]+$")

    fun inspectHeaderHex(bytes: ByteArray, maxBytes: Int = 8): String {
        if (bytes.isEmpty()) return ""
        val count = minOf(bytes.size, maxBytes)
        val sb = StringBuilder(count * 2)
        for (i in 0 until count) {
            sb.append(String.format(Locale.US, "%02X", bytes[i].toInt() and 0xFF))
        }
        return sb.toString()
    }

    fun importBytes(bytes: ByteArray, fileName: String? = null): Result<ImportedProxyResult> {
        val sourceLabel = fileName?.trim()?.takeIf { it.isNotEmpty() } ?: "Imported file"
        val ext = extractExtension(sourceLabel)

        if (bytes.isEmpty()) {
            return Result.failure(IllegalArgumentException("File is empty."))
        }
        if (bytes.size > MAX_FILE_BYTES) {
            return Result.failure(IllegalArgumentException("File is too large (max 2 MB)."))
        }

        val effectiveBytes = if (isGzip(bytes)) {
            decompressGzipLimited(bytes, MAX_FILE_BYTES).getOrElse {
                return Result.failure(IllegalArgumentException(it.message ?: "Failed to decompress gzip file."))
            }
        } else {
            bytes
        }

        if (isLikelyBinary(effectiveBytes)) {
            val msg = when {
                ext in NPVT_EXTENSIONS -> NPVT_LOCKED_MESSAGE
                ext in LOCKED_EXTENSIONS -> LOCKED_TUNNEL_MESSAGE
                else -> BINARY_UNSUPPORTED_MESSAGE
            }
            return Result.failure(IllegalArgumentException(msg))
        }

        val decoded = String(effectiveBytes, StandardCharsets.UTF_8).removePrefix("\uFEFF").trim()
        return parseTextInternal(decoded, sourceLabel, ext, base64Depth = 2)
    }

    fun importText(rawText: String, sourceName: String = "Shared text"): Result<ImportedProxyResult> {
        val sourceLabel = sourceName.trim().ifEmpty { "Shared text" }
        val text = rawText.removePrefix("\uFEFF").trim()
        if (text.isEmpty()) {
            return Result.failure(IllegalArgumentException("No proxy text found."))
        }
        val bytesLen = text.toByteArray(StandardCharsets.UTF_8).size
        if (bytesLen > MAX_FILE_BYTES) {
            return Result.failure(IllegalArgumentException("Text is too large (max 2 MB)."))
        }
        return parseTextInternal(text, sourceLabel, extractExtension(sourceLabel), base64Depth = 2)
    }

    private fun parseTextInternal(
        text: String,
        sourceLabel: String,
        ext: String,
        base64Depth: Int
    ): Result<ImportedProxyResult> {
        if (text.isEmpty()) {
            return Result.failure(IllegalArgumentException("File is empty."))
        }

        if (text.startsWith("{") || text.startsWith("[")) {
            val jsonEntries = parseJsonEntries(text)
            if (jsonEntries.isNotEmpty()) {
                return Result.success(ImportedProxyResult(jsonEntries, sourceLabel))
            }
        }

        val directUris = extractUriEntries(text)
        if (directUris.isNotEmpty()) {
            return Result.success(ImportedProxyResult(directUris, sourceLabel))
        }

        if (text.contains("%3A%2F%2F", ignoreCase = true)) {
            val urlDecoded = runCatching {
                URLDecoder.decode(text.replace("+", "%2B"), StandardCharsets.UTF_8.name())
            }.getOrNull()?.trim()
            if (!urlDecoded.isNullOrEmpty() && urlDecoded != text) {
                val urlUris = extractUriEntries(urlDecoded)
                if (urlUris.isNotEmpty()) {
                    return Result.success(ImportedProxyResult(urlUris, sourceLabel))
                }
            }
        }

        if (ext == ".yaml" || ext == ".yml" || text.contains(Regex("(?im)^\\s*proxies\\s*:"))) {
            val yamlEntries = parseClashYamlEntries(text)
            if (yamlEntries.isNotEmpty()) {
                return Result.success(ImportedProxyResult(yamlEntries, sourceLabel))
            }
        }

        if (base64Depth > 0) {
            val compact = text.replace("\r", "").replace("\n", "").replace(" ", "").replace("\t", "")
            if (compact.length >= 16 && BASE64_CHARS_REGEX.matches(compact)) {
                val decodedBytes = runCatching { decodeBase64Flexible(compact) }.getOrNull()
                if (decodedBytes != null && decodedBytes.isNotEmpty()) {
                    val unwrapped = if (isGzip(decodedBytes)) {
                        decompressGzipLimited(decodedBytes, MAX_FILE_BYTES).getOrNull() ?: decodedBytes
                    } else {
                        decodedBytes
                    }
                    if (isLikelyBinary(unwrapped)) {
                        val headerAscii = String(
                            unwrapped,
                            0,
                            minOf(8, unwrapped.size),
                            StandardCharsets.ISO_8859_1
                        )
                        val msg = if (ext in NPVT_EXTENSIONS || headerAscii.startsWith("npvt", ignoreCase = true)) {
                            NPVT_LOCKED_MESSAGE
                        } else {
                            "Encrypted or binary payload detected. Import an unlocked .json, .txt, .yaml, .sub file, or a proxy URI link."
                        }
                        return Result.failure(IllegalArgumentException(msg))
                    }
                    val decodedText = String(unwrapped, StandardCharsets.UTF_8).removePrefix("\uFEFF").trim()
                    if (decodedText.isNotEmpty() && decodedText != text) {
                        val nested = parseTextInternal(decodedText, sourceLabel, ext, base64Depth - 1)
                        if (nested.isSuccess) return nested
                    }
                }
            }
        }

        val fallback = if (ext in NPVT_EXTENSIONS) NPVT_LOCKED_MESSAGE else NOT_FOUND_MESSAGE
        return Result.failure(IllegalArgumentException(fallback))
    }

    private fun parseJsonEntries(text: String): List<ImportedProxyEntry> {
        val trimmed = text.trim()
        val entries = mutableListOf<ImportedProxyEntry>()
        if (trimmed.startsWith("[")) {
            val arr = runCatching { JSONArray(trimmed) }.getOrNull() ?: return emptyList()
            for (i in 0 until arr.length()) {
                val item = arr.opt(i) ?: continue
                when (item) {
                    is String -> addParsedEntry(entries, item)
                    is JSONObject -> parseSingleJsonObject(item, entries)
                }
            }
            return entries
        }

        val obj = runCatching { JSONObject(trimmed) }.getOrNull() ?: return emptyList()
        if (obj.has("outbounds")) {
            val outbounds = obj.optJSONArray("outbounds")
            if (outbounds != null && outbounds.length() > 0) {
                var looksLikeSingbox = false
                for (i in 0 until outbounds.length()) {
                    val ob = outbounds.optJSONObject(i) ?: continue
                    val type = ob.optString("type").lowercase(Locale.US)
                    if (!ob.has("protocol") && type in SINGBOX_PROXY_TYPES) {
                        looksLikeSingbox = true
                        break
                    }
                }

                if (looksLikeSingbox) {
                    for (i in 0 until outbounds.length()) {
                        val ob = outbounds.optJSONObject(i) ?: continue
                        val uri = convertSingboxOutboundToUri(ob)
                        if (uri != null) {
                            addParsedEntry(entries, uri)
                        }
                    }
                    if (entries.isNotEmpty()) return entries
                }

                val parsedRes = ProxyUriParser.parse(trimmed)
                if (parsedRes.isSuccess) {
                    val parsed = parsedRes.getOrThrow()
                    var label = parsed.protocolLabel
                    for (i in 0 until outbounds.length()) {
                        val ob = outbounds.optJSONObject(i) ?: continue
                        val proto = ob.optString("protocol").trim().lowercase(Locale.US)
                        if (proto.isNotEmpty() && proto !in NON_PROXY_XRAY_PROTOCOLS) {
                            label = proto.uppercase(Locale.US)
                            break
                        }
                    }
                    entries.add(ImportedProxyEntry(parsed.displayName, label, trimmed))
                    return entries
                }
            }
        }

        if (obj.has("servers")) {
            val servers = obj.optJSONArray("servers")
            if (servers != null && servers.length() > 0) {
                for (i in 0 until servers.length()) {
                    val srv = servers.optJSONObject(i) ?: continue
                    val host = srv.optString("server").trim()
                    val port = srv.optInt("server_port", 0)
                    val method = srv.optString("method").trim()
                    val password = srv.optString("password").trim()
                    if (host.isEmpty() || port !in 1..65535 || method.isEmpty() || password.isEmpty()) continue
                    val remarks = srv.optString("remarks").trim().ifEmpty { "$host:$port" }
                    val creds = Base64.getUrlEncoder().withoutPadding()
                        .encodeToString("$method:$password".toByteArray(StandardCharsets.UTF_8))
                    addParsedEntry(entries, "ss://$creds@${formatHost(host)}:$port#${urlEncode(remarks)}")
                }
                if (entries.isNotEmpty()) return entries
            }
        }

        parseSingleJsonObject(obj, entries)
        return entries
    }

    private fun parseSingleJsonObject(obj: JSONObject, target: MutableList<ImportedProxyEntry>) {
        if (obj.has("protocol")) {
            val raw = obj.toString()
            val parsed = ProxyUriParser.parse(raw).getOrNull()
            if (parsed != null) {
                target.add(ImportedProxyEntry(parsed.displayName, parsed.protocolLabel, raw))
                return
            }
        }

        val type = obj.optString("type").lowercase(Locale.US)
        if (type in SINGBOX_PROXY_TYPES) {
            val uri = convertSingboxOutboundToUri(obj)
            if (uri != null) {
                addParsedEntry(target, uri)
                return
            }
        }

        if (obj.has("add") && obj.has("id") && obj.has("port")) {
            val b64 = Base64.getEncoder().encodeToString(obj.toString().toByteArray(StandardCharsets.UTF_8))
            addParsedEntry(target, "vmess://$b64")
        }
    }

    private fun convertSingboxOutboundToUri(obj: JSONObject): String? {
        val type = obj.optString("type").lowercase(Locale.US)
        val server = obj.optString("server").trim()
        val port = obj.optInt("server_port", 0)
        if (server.isEmpty() || port !in 1..65535) return null
        val tag = obj.optString("tag").trim().ifEmpty { "$server:$port" }
        val hostFormatted = formatHost(server)

        val tlsObj = obj.optJSONObject("tls")
        val tlsEnabled = tlsObj?.optBoolean("enabled", false) ?: false
        val sni = tlsObj?.optString("server_name")?.trim().orEmpty()
        val insecure = tlsObj?.optBoolean("insecure", false) ?: false
        val utlsFp = tlsObj?.optJSONObject("utls")?.optString("fingerprint")?.trim().orEmpty()
        val alpnList = mutableListOf<String>()
        tlsObj?.optJSONArray("alpn")?.let { arr ->
            for (i in 0 until arr.length()) {
                val a = arr.optString(i).trim()
                if (a.isNotEmpty()) alpnList.add(a)
            }
        }
        val realityObj = tlsObj?.optJSONObject("reality")
        val realityEnabled = realityObj?.optBoolean("enabled", false) ?: false
        val pbk = realityObj?.optString("public_key")?.trim().orEmpty()
        val sid = realityObj?.optString("short_id")?.trim().orEmpty()

        val transportObj = obj.optJSONObject("transport")
        val rawTransportType = transportObj?.optString("type")?.lowercase(Locale.US).orEmpty()
        val path = transportObj?.optString("path")?.trim().orEmpty()
        val serviceName = transportObj?.optString("service_name")?.trim().orEmpty()
        var transportHost = transportObj?.optString("host")?.trim().orEmpty()
        if (transportHost.isEmpty()) {
            transportHost = transportObj?.optJSONObject("headers")?.let { getHeaderIgnoreCase(it, "host") }.orEmpty()
        }
        if (transportHost.isEmpty()) {
            transportObj?.optJSONArray("host")?.let { arr ->
                if (arr.length() > 0) transportHost = arr.optString(0).trim()
            }
        }

        val query = LinkedHashMap<String, String>()
        when {
            realityEnabled -> {
                query["security"] = "reality"
                if (pbk.isNotEmpty()) query["pbk"] = pbk
                if (sid.isNotEmpty()) query["sid"] = sid
                if (sni.isNotEmpty()) query["sni"] = sni
                query["fp"] = utlsFp.ifEmpty { "chrome" }
            }
            tlsEnabled -> {
                query["security"] = "tls"
                if (sni.isNotEmpty()) query["sni"] = sni
                if (utlsFp.isNotEmpty()) query["fp"] = utlsFp
                if (alpnList.isNotEmpty()) query["alpn"] = alpnList.joinToString(",")
                if (insecure) query["allowInsecure"] = "1"
            }
            else -> query["security"] = "none"
        }

        when (rawTransportType) {
            "ws" -> {
                query["type"] = "ws"
                if (path.isNotEmpty()) query["path"] = path
                if (transportHost.isNotEmpty()) query["host"] = transportHost
            }
            "grpc" -> {
                query["type"] = "grpc"
                if (serviceName.isNotEmpty()) query["serviceName"] = serviceName
            }
            "http", "h2" -> {
                query["type"] = "http"
                if (path.isNotEmpty()) query["path"] = path
                if (transportHost.isNotEmpty()) query["host"] = transportHost
            }
            "httpupgrade" -> {
                query["type"] = "httpupgrade"
                if (path.isNotEmpty()) query["path"] = path
                if (transportHost.isNotEmpty()) query["host"] = transportHost
            }
            else -> query["type"] = "tcp"
        }

        return when (type) {
            "vless" -> {
                val uuid = obj.optString("uuid").trim()
                if (uuid.isEmpty()) return null
                query["encryption"] = "none"
                obj.optString("flow").trim().takeIf { it.isNotEmpty() }?.let { query["flow"] = it }
                "vless://${urlEncode(uuid)}@$hostFormatted:$port?${buildQueryString(query)}#${urlEncode(tag)}"
            }
            "vmess" -> {
                val uuid = obj.optString("uuid").trim()
                if (uuid.isEmpty()) return null
                val net = when (rawTransportType) {
                    "ws", "grpc", "http", "h2" -> if (rawTransportType == "h2") "h2" else rawTransportType
                    else -> "tcp"
                }
                val vmessJson = JSONObject()
                    .put("v", "2")
                    .put("ps", tag)
                    .put("add", server)
                    .put("port", port.toString())
                    .put("id", uuid)
                    .put("aid", obj.optInt("alter_id", 0).toString())
                    .put("scy", obj.optString("security").ifBlank { "auto" })
                    .put("net", net)
                    .put("type", "none")
                    .put("host", transportHost)
                    .put("path", if (net == "grpc") serviceName else path)
                    .put("tls", if (tlsEnabled) "tls" else "")
                    .put("sni", sni)
                    .put("fp", utlsFp)
                    .put("alpn", alpnList.joinToString(","))
                val b64 = Base64.getEncoder().encodeToString(vmessJson.toString().toByteArray(StandardCharsets.UTF_8))
                "vmess://$b64"
            }
            "trojan" -> {
                val password = obj.optString("password").trim()
                if (password.isEmpty()) return null
                "trojan://${urlEncode(password)}@$hostFormatted:$port?${buildQueryString(query)}#${urlEncode(tag)}"
            }
            "shadowsocks" -> {
                val method = obj.optString("method").trim()
                val password = obj.optString("password").trim()
                if (method.isEmpty() || password.isEmpty()) return null
                val creds = Base64.getUrlEncoder().withoutPadding()
                    .encodeToString("$method:$password".toByteArray(StandardCharsets.UTF_8))
                "ss://$creds@$hostFormatted:$port#${urlEncode(tag)}"
            }
            "socks" -> {
                val user = obj.optString("username").trim()
                val pass = obj.optString("password").trim()
                val auth = buildAuthPrefix(user, pass)
                "socks5://$auth$hostFormatted:$port#${urlEncode(tag)}"
            }
            "http" -> {
                val user = obj.optString("username").trim()
                val pass = obj.optString("password").trim()
                val auth = buildAuthPrefix(user, pass)
                val scheme = if (tlsEnabled) "https" else "http"
                "$scheme://$auth$hostFormatted:$port#${urlEncode(tag)}"
            }
            else -> null
        }
    }

    private fun extractUriEntries(text: String): List<ImportedProxyEntry> {
        val entries = mutableListOf<ImportedProxyEntry>()
        val seen = HashSet<String>()

        for (match in PROXY_URI_REGEX.findAll(text)) {
            val candidate = trimTrailingPunctuation(match.value)
            if (seen.add(candidate)) {
                addParsedEntry(entries, candidate)
            }
        }

        if (entries.isNotEmpty()) return entries

        for (match in HTTP_URI_REGEX.findAll(text)) {
            val candidate = trimTrailingPunctuation(match.value)
            if (!isExplicitProxyHttpUri(candidate)) continue
            if (seen.add(candidate)) {
                addParsedEntry(entries, candidate)
            }
        }

        return entries
    }

    private fun isExplicitProxyHttpUri(uri: String): Boolean {
        val withoutScheme = uri.substringAfter("://")
        val authority = withoutScheme.substringBefore('/').substringBefore('?').substringBefore('#')
        val hasUserPass = authority.contains('@') && authority.substringBeforeLast('@').contains(':')
        val hostPort = if (authority.contains('@')) authority.substringAfterLast('@') else authority
        val hasExplicitPort = if (hostPort.startsWith("[")) {
            hostPort.contains("]:")
        } else {
            val idx = hostPort.lastIndexOf(':')
            idx > 0 && hostPort.substring(idx + 1).toIntOrNull() in 1..65535
        }
        return hasExplicitPort || hasUserPass
    }

    private fun trimTrailingPunctuation(raw: String): String {
        var value = raw.trim()
        while (value.isNotEmpty()) {
            val last = value.last()
            val shouldTrim = when (last) {
                ',', ';', '.', '>' -> true
                ')' -> value.count { it == ')' } > value.count { it == '(' }
                ']' -> value.count { it == ']' } > value.count { it == '[' }
                else -> false
            }
            if (shouldTrim) {
                value = value.dropLast(1)
            } else {
                break
            }
        }
        return value
    }

    private fun parseClashYamlEntries(text: String): List<ImportedProxyEntry> {
        val entries = mutableListOf<ImportedProxyEntry>()
        val lines = text.split(Regex("\\r?\\n"))
        var inProxiesSection = false
        var proxiesIndent = -1
        var current = mutableMapOf<String, String>()
        var currentSection = ""
        var currentSubSection = ""
        var itemIndent = -1

        fun flushCurrent() {
            if (current.isEmpty()) return
            val uri = convertClashMapToUri(current)
            if (uri != null) addParsedEntry(entries, uri)
            current = mutableMapOf()
            currentSection = ""
            currentSubSection = ""
        }

        for (rawLine in lines) {
            val stripped = stripYamlComment(rawLine)
            if (stripped.isBlank()) continue
            val indent = stripped.indexOfFirst { !it.isWhitespace() }.coerceAtLeast(0)
            val content = stripped.trim()

            if (!inProxiesSection) {
                if (content == "proxies:" || content.startsWith("proxies: ")) {
                    inProxiesSection = true
                    proxiesIndent = indent
                    continue
                }
                if (content.startsWith("- {") && content.endsWith("}")) {
                    val map = parseInlineYamlMap(content.removePrefix("- ").trim())
                    val uri = convertClashMapToUri(map)
                    if (uri != null) addParsedEntry(entries, uri)
                }
                continue
            }

            if (indent <= proxiesIndent && !content.startsWith("- ")) {
                flushCurrent()
                inProxiesSection = false
                continue
            }

            if (content.startsWith("- ")) {
                flushCurrent()
                itemIndent = indent
                val rest = content.removePrefix("- ").trim()
                if (rest.startsWith("{") && rest.endsWith("}")) {
                    val map = parseInlineYamlMap(rest)
                    val uri = convertClashMapToUri(map)
                    if (uri != null) addParsedEntry(entries, uri)
                } else {
                    val kv = splitYamlKv(rest)
                    if (kv != null) {
                        current[kv.first.lowercase(Locale.US)] = unquoteYaml(kv.second)
                    }
                }
                continue
            }

            if (itemIndent < 0 || indent <= itemIndent) continue

            val kv = splitYamlKv(content) ?: continue
            val key = kv.first.lowercase(Locale.US)
            val rawVal = kv.second.trim()

            if (rawVal.startsWith("{") && rawVal.endsWith("}")) {
                val nested = parseInlineYamlMap(rawVal)
                val prefix = if (currentSection.isNotEmpty() && indent > itemIndent + 2) "$currentSection.$key" else key
                for ((nk, nv) in nested) {
                    current["$prefix.${nk.lowercase(Locale.US)}"] = nv
                }
                continue
            }

            if (rawVal.isEmpty()) {
                if (indent <= itemIndent + 2) {
                    currentSection = key
                    currentSubSection = ""
                } else {
                    currentSubSection = key
                }
                continue
            }

            val fullKey = when {
                indent <= itemIndent + 2 -> {
                    currentSection = ""
                    currentSubSection = ""
                    key
                }
                currentSubSection.isNotEmpty() && indent >= itemIndent + 6 -> "$currentSection.$currentSubSection.$key"
                currentSection.isNotEmpty() -> "$currentSection.$key"
                else -> key
            }
            current[fullKey] = unquoteYaml(rawVal)
        }

        flushCurrent()
        return entries
    }

    private fun parseInlineYamlMap(raw: String): Map<String, String> {
        val inner = raw.trim().removePrefix("{").removeSuffix("}")
        val result = LinkedHashMap<String, String>()
        val parts = mutableListOf<String>()
        val buf = StringBuilder()
        var braceDepth = 0
        var bracketDepth = 0
        var quote: Char? = null

        for (ch in inner) {
            if (quote != null) {
                buf.append(ch)
                if (ch == quote) quote = null
                continue
            }
            when (ch) {
                '"', '\'' -> {
                    quote = ch
                    buf.append(ch)
                }
                '{' -> {
                    braceDepth++
                    buf.append(ch)
                }
                '}' -> {
                    braceDepth--
                    buf.append(ch)
                }
                '[' -> {
                    bracketDepth++
                    buf.append(ch)
                }
                ']' -> {
                    bracketDepth--
                    buf.append(ch)
                }
                ',' -> if (braceDepth == 0 && bracketDepth == 0) {
                    parts.add(buf.toString())
                    buf.setLength(0)
                } else {
                    buf.append(ch)
                }
                else -> buf.append(ch)
            }
        }
        if (buf.isNotEmpty()) parts.add(buf.toString())

        for (part in parts) {
            val kv = splitYamlKv(part.trim()) ?: continue
            val k = kv.first.lowercase(Locale.US)
            val v = kv.second.trim()
            if (v.startsWith("{") && v.endsWith("}")) {
                val nested = parseInlineYamlMap(v)
                for ((nk, nv) in nested) {
                    result["$k.${nk.lowercase(Locale.US)}"] = nv
                }
            } else {
                result[k] = unquoteYaml(v)
            }
        }
        return result
    }

    private fun convertClashMapToUri(map: Map<String, String>): String? {
        val type = map["type"]?.lowercase(Locale.US) ?: return null
        val server = map["server"]?.trim().orEmpty()
        val port = map["port"]?.toIntOrNull() ?: 0
        if (server.isEmpty() || port !in 1..65535) return null
        val name = map["name"]?.trim().orEmpty().ifEmpty { "$server:$port" }
        val hostFormatted = formatHost(server)
        val tls = map["tls"]?.equals("true", ignoreCase = true) == true
        val sni = map["servername"] ?: map["sni"] ?: ""
        val fp = map["client-fingerprint"] ?: map["fp"] ?: ""
        val network = (map["network"] ?: "tcp").lowercase(Locale.US)
        val skipCert = map["skip-cert-verify"]?.equals("true", ignoreCase = true) == true
        val wsPath = map["ws-opts.path"] ?: map["ws-path"] ?: ""
        val wsHost = map["ws-opts.headers.host"] ?: map["ws-headers.host"] ?: ""
        val grpcService = map["grpc-opts.grpc-service-name"] ?: map["grpc-service-name"] ?: ""
        val h2Path = map["h2-opts.path"] ?: ""
        val h2Host = map["h2-opts.host"]?.trim('[', ']')?.split(',')?.firstOrNull()?.let { unquoteYaml(it.trim()) } ?: ""
        val pbk = map["reality-opts.public-key"] ?: ""
        val sid = map["reality-opts.short-id"] ?: ""

        val query = LinkedHashMap<String, String>()
        when {
            pbk.isNotEmpty() -> {
                query["security"] = "reality"
                query["pbk"] = pbk
                if (sid.isNotEmpty()) query["sid"] = sid
                if (sni.isNotEmpty()) query["sni"] = sni
                query["fp"] = fp.ifEmpty { "chrome" }
            }
            tls -> {
                query["security"] = "tls"
                if (sni.isNotEmpty()) query["sni"] = sni
                if (fp.isNotEmpty()) query["fp"] = fp
                if (skipCert) query["allowInsecure"] = "1"
            }
            else -> query["security"] = "none"
        }

        when (network) {
            "ws" -> {
                query["type"] = "ws"
                if (wsPath.isNotEmpty()) query["path"] = wsPath
                if (wsHost.isNotEmpty()) query["host"] = wsHost
            }
            "grpc" -> {
                query["type"] = "grpc"
                if (grpcService.isNotEmpty()) query["serviceName"] = grpcService
            }
            "h2", "http" -> {
                query["type"] = "http"
                if (h2Path.isNotEmpty()) query["path"] = h2Path
                if (h2Host.isNotEmpty()) query["host"] = h2Host
            }
            else -> query["type"] = "tcp"
        }

        return when (type) {
            "vless" -> {
                val uuid = map["uuid"]?.trim().orEmpty()
                if (uuid.isEmpty()) return null
                query["encryption"] = "none"
                map["flow"]?.takeIf { it.isNotBlank() }?.let { query["flow"] = it }
                "vless://${urlEncode(uuid)}@$hostFormatted:$port?${buildQueryString(query)}#${urlEncode(name)}"
            }
            "vmess" -> {
                val uuid = map["uuid"]?.trim().orEmpty()
                if (uuid.isEmpty()) return null
                val vmessObj = JSONObject()
                    .put("v", "2")
                    .put("ps", name)
                    .put("add", server)
                    .put("port", port.toString())
                    .put("id", uuid)
                    .put("aid", (map["alterid"] ?: "0"))
                    .put("scy", (map["cipher"] ?: "auto"))
                    .put("net", if (network == "h2") "h2" else network)
                    .put("type", "none")
                    .put("host", if (network == "h2") h2Host else wsHost)
                    .put("path", when (network) {
                        "grpc" -> grpcService
                        "h2" -> h2Path
                        else -> wsPath
                    })
                    .put("tls", if (tls) "tls" else "")
                    .put("sni", sni)
                    .put("fp", fp)
                val b64 = Base64.getEncoder().encodeToString(vmessObj.toString().toByteArray(StandardCharsets.UTF_8))
                "vmess://$b64"
            }
            "trojan" -> {
                val password = map["password"]?.trim().orEmpty()
                if (password.isEmpty()) return null
                if (!tls && pbk.isEmpty()) query["security"] = "tls"
                "trojan://${urlEncode(password)}@$hostFormatted:$port?${buildQueryString(query)}#${urlEncode(name)}"
            }
            "ss", "shadowsocks" -> {
                val method = map["cipher"]?.trim().orEmpty()
                val password = map["password"]?.trim().orEmpty()
                if (method.isEmpty() || password.isEmpty()) return null
                val creds = Base64.getUrlEncoder().withoutPadding()
                    .encodeToString("$method:$password".toByteArray(StandardCharsets.UTF_8))
                "ss://$creds@$hostFormatted:$port#${urlEncode(name)}"
            }
            "socks5" -> {
                val auth = buildAuthPrefix(map["username"].orEmpty(), map["password"].orEmpty())
                "socks5://$auth$hostFormatted:$port#${urlEncode(name)}"
            }
            "http" -> {
                val auth = buildAuthPrefix(map["username"].orEmpty(), map["password"].orEmpty())
                val scheme = if (tls) "https" else "http"
                "$scheme://$auth$hostFormatted:$port#${urlEncode(name)}"
            }
            else -> null
        }
    }

    private fun addParsedEntry(target: MutableList<ImportedProxyEntry>, uriOrJson: String) {
        val parsed = ProxyUriParser.parse(uriOrJson).getOrNull() ?: return
        target.add(ImportedProxyEntry(parsed.displayName, parsed.protocolLabel, uriOrJson.trim()))
    }

    private fun isGzip(bytes: ByteArray): Boolean =
        bytes.size >= 2 && (bytes[0].toInt() and 0xFF) == 0x1F && (bytes[1].toInt() and 0xFF) == 0x8B

    private fun decompressGzipLimited(bytes: ByteArray, maxBytes: Int): Result<ByteArray> = runCatching {
        GZIPInputStream(ByteArrayInputStream(bytes)).use { input ->
            val output = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            var total = 0
            while (true) {
                val read = input.read(buf)
                if (read <= 0) break
                total += read
                if (total > maxBytes) {
                    throw IllegalArgumentException("Decompressed file exceeds 2 MB limit.")
                }
                output.write(buf, 0, read)
            }
            output.toByteArray()
        }
    }

    private fun isLikelyBinary(bytes: ByteArray): Boolean {
        val sampleLen = minOf(bytes.size, 8192)
        var controlCount = 0
        for (i in 0 until sampleLen) {
            val b = bytes[i].toInt() and 0xFF
            if (b == 0) return true
            if (b < 0x09 || b in 0x0E..0x1F) controlCount++
        }
        return controlCount * 20 > sampleLen
    }

    private fun stripYamlComment(line: String): String {
        var quote: Char? = null
        for (i in line.indices) {
            val ch = line[i]
            if (quote != null) {
                if (ch == quote) quote = null
                continue
            }
            if (ch == '"' || ch == '\'') {
                quote = ch
            } else if (ch == '#' && (i == 0 || line[i - 1].isWhitespace())) {
                return line.substring(0, i)
            }
        }
        return line
    }

    private fun splitYamlKv(text: String): Pair<String, String>? {
        val idx = text.indexOf(':')
        if (idx <= 0) return null
        val key = text.substring(0, idx).trim()
        if (key.isEmpty()) return null
        val value = text.substring(idx + 1).trim()
        return key to value
    }

    private fun unquoteYaml(value: String): String {
        val v = value.trim()
        if (v.length >= 2 && ((v.startsWith("\"") && v.endsWith("\"")) || (v.startsWith("'") && v.endsWith("'")))) {
            return v.substring(1, v.length - 1)
        }
        return v
    }

    private fun getHeaderIgnoreCase(headers: JSONObject, target: String): String {
        val keys = headers.keys()
        while (keys.hasNext()) {
            val key = keys.next()
            if (key.equals(target, ignoreCase = true)) {
                return headers.optString(key).trim()
            }
        }
        return ""
    }

    private fun buildAuthPrefix(user: String, pass: String): String {
        if (user.isEmpty() && pass.isEmpty()) return ""
        return "${urlEncode(user)}:${urlEncode(pass)}@"
    }

    private fun buildQueryString(params: Map<String, String>): String =
        params.entries.joinToString("&") { (k, v) -> "${urlEncode(k)}=${urlEncode(v)}" }

    private fun formatHost(host: String): String =
        if (host.contains(':') && !host.startsWith("[")) "[$host]" else host

    private fun urlEncode(value: String): String =
        URLEncoder.encode(value, StandardCharsets.UTF_8.name()).replace("+", "%20")

    private fun extractExtension(name: String): String {
        val idx = name.lastIndexOf('.')
        return if (idx >= 0) name.substring(idx).lowercase(Locale.US) else ""
    }

    private fun decodeBase64Flexible(input: String): ByteArray {
        val cleaned = input.replace('-', '+').replace('_', '/')
        val padded = when (cleaned.length % 4) {
            2 -> "$cleaned=="
            3 -> "$cleaned="
            else -> cleaned
        }
        return Base64.getDecoder().decode(padded)
    }
}
