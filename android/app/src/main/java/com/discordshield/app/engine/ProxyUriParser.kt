package com.discordshield.app.engine

import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.Locale

enum class ProxyTransportKind {
    SOCKS5,
    HTTP,
    XRAY
}

data class ParsedCustomProxy(
    val kind: ProxyTransportKind,
    val protocolLabel: String,
    val displayName: String,
    val host: String = "",
    val port: Int = 0,
    val username: String? = null,
    val password: String? = null,
    val xrayOutboundJson: String? = null,
    val rawXrayConfigJson: String? = null
)

object ProxyUriParser {
    fun parse(rawInput: String): Result<ParsedCustomProxy> {
        val text = rawInput.trim()
        if (text.isEmpty()) {
            return Result.failure(IllegalArgumentException("Enter a proxy or V2Ray URI."))
        }
        return runCatching {
            when {
                text.startsWith("{") -> parseRawJson(text)
                text.startsWith("socks5://", ignoreCase = true) ||
                    text.startsWith("socks://", ignoreCase = true) -> parseStandardProxy(text, ProxyTransportKind.SOCKS5, "SOCKS5")
                text.startsWith("http://", ignoreCase = true) ||
                    text.startsWith("https://", ignoreCase = true) -> parseStandardProxy(text, ProxyTransportKind.HTTP, "HTTP")
                text.startsWith("vless://", ignoreCase = true) -> parseVless(text)
                text.startsWith("vmess://", ignoreCase = true) -> parseVmess(text)
                text.startsWith("trojan://", ignoreCase = true) -> parseTrojan(text)
                text.startsWith("ss://", ignoreCase = true) -> parseShadowsocks(text)
                else -> throw IllegalArgumentException("Unsupported URI scheme. Use vless://, vmess://, trojan://, ss://, socks5://, http://, or JSON.")
            }
        }
    }

    fun buildXrayConfig(parsed: ParsedCustomProxy, localSocksPort: Int): String {
        val inbound = JSONObject()
            .put("tag", "socks-in")
            .put("listen", "127.0.0.1")
            .put("port", localSocksPort)
            .put("protocol", "socks")
            .put("settings", JSONObject().put("auth", "noauth").put("udp", true))

        if (!parsed.rawXrayConfigJson.isNullOrBlank()) {
            val root = JSONObject(parsed.rawXrayConfigJson)
            root.put("inbounds", JSONArray().put(inbound))
            if (!root.has("log")) {
                root.put("log", JSONObject().put("loglevel", "warning"))
            }
            return root.toString()
        }

        val outboundJson = parsed.xrayOutboundJson
            ?: throw IllegalArgumentException("Missing Xray outbound configuration.")
        val proxyOutbound = JSONObject(outboundJson).put("tag", "proxy")
        val outbounds = JSONArray()
            .put(proxyOutbound)
            .put(JSONObject().put("tag", "direct").put("protocol", "freedom"))

        return JSONObject()
            .put("log", JSONObject().put("loglevel", "warning"))
            .put("inbounds", JSONArray().put(inbound))
            .put("outbounds", outbounds)
            .toString()
    }

    private fun parseStandardProxy(text: String, kind: ProxyTransportKind, label: String): ParsedCustomProxy {
        val (noFrag, frag) = splitFragment(text)
        val uri = URI(noFrag)
        val host = uri.host ?: throw IllegalArgumentException("Missing host in $label URI.")
        val port = if (uri.port > 0) uri.port else if (text.startsWith("https://", true)) 443 else 1080
        validatePort(port)
        var user: String? = null
        var pass: String? = null
        val userInfo = uri.rawUserInfo
        if (!userInfo.isNullOrEmpty()) {
            val sep = userInfo.indexOf(':')
            if (sep >= 0) {
                user = urlDecode(userInfo.substring(0, sep))
                pass = urlDecode(userInfo.substring(sep + 1))
            } else {
                user = urlDecode(userInfo)
            }
        }
        val name = frag?.takeIf { it.isNotBlank() } ?: "$host:$port"
        return ParsedCustomProxy(
            kind = kind,
            protocolLabel = label,
            displayName = name,
            host = host,
            port = port,
            username = user,
            password = pass
        )
    }

    private fun parseVless(text: String): ParsedCustomProxy {
        val (noFrag, frag) = splitFragment(text)
        val uri = URI(noFrag)
        val uuid = uri.userInfo?.takeIf { it.isNotBlank() } ?: throw IllegalArgumentException("VLESS URI missing UUID.")
        val host = uri.host ?: throw IllegalArgumentException("VLESS URI missing host.")
        val port = if (uri.port > 0) uri.port else 443
        validatePort(port)
        val params = parseQuery(uri.rawQuery)

        val settings = JSONObject()
            .put("address", host)
            .put("port", port)
            .put("id", uuid)
            .put("encryption", params["encryption"]?.ifBlank { "none" } ?: "none")
        params["flow"]?.takeIf { it.isNotBlank() }?.let { settings.put("flow", it) }

        val outbound = JSONObject()
            .put("protocol", "vless")
            .put("settings", settings)
            .put("streamSettings", buildStreamSettings(params, defaultHost = host))

        val secLabel = params["security"]?.uppercase(Locale.US)?.takeIf { it.isNotBlank() && it != "NONE" }
        val label = if (secLabel != null) "VLESS+$secLabel" else "VLESS"
        return ParsedCustomProxy(
            kind = ProxyTransportKind.XRAY,
            protocolLabel = label,
            displayName = frag?.takeIf { it.isNotBlank() } ?: "$host:$port",
            host = host,
            port = port,
            xrayOutboundJson = outbound.toString()
        )
    }

    private fun parseVmess(text: String): ParsedCustomProxy {
        val (noFrag, frag) = splitFragment(text)
        val encoded = noFrag.substring(8).trim()
        if (encoded.isEmpty()) throw IllegalArgumentException("VMess URI payload is empty.")
        val decoded = String(decodeBase64Flexible(encoded), StandardCharsets.UTF_8)
        val json = JSONObject(decoded)

        val host = json.optString("add").trim()
        if (host.isEmpty()) throw IllegalArgumentException("VMess URI missing address.")
        val port = json.optInt("port", json.optString("port").toIntOrNull() ?: 0)
        validatePort(port)
        val uuid = json.optString("id").trim()
        if (uuid.isEmpty()) throw IllegalArgumentException("VMess URI missing UUID.")
        val alterId = json.optInt("aid", json.optString("aid").toIntOrNull() ?: 0)
        val scy = json.optString("scy").ifBlank { "auto" }

        val settings = JSONObject()
            .put("address", host)
            .put("port", port)
            .put("id", uuid)
            .put("alterId", alterId)
            .put("security", scy)

        val params = mutableMapOf<String, String>()
        val net = json.optString("net").ifBlank { "tcp" }.lowercase(Locale.US)
        params["type"] = if (net == "h2") "http" else net
        val tls = json.optString("tls").lowercase(Locale.US)
        params["security"] = if (tls == "tls") "tls" else "none"
        json.optString("sni").takeIf { it.isNotBlank() }?.let { params["sni"] = it }
        json.optString("host").takeIf { it.isNotBlank() }?.let { params["host"] = it }
        json.optString("path").takeIf { it.isNotBlank() }?.let { params["path"] = it }
        json.optString("alpn").takeIf { it.isNotBlank() }?.let { params["alpn"] = it }
        json.optString("fp").takeIf { it.isNotBlank() }?.let { params["fp"] = it }
        json.optString("type").takeIf { it.isNotBlank() && net == "tcp" }?.let { params["headerType"] = it }
        if (net == "grpc") {
            json.optString("path").takeIf { it.isNotBlank() }?.let { params["serviceName"] = it }
        }

        val outbound = JSONObject()
            .put("protocol", "vmess")
            .put("settings", settings)
            .put("streamSettings", buildStreamSettings(params, defaultHost = host))

        val ps = json.optString("ps").takeIf { it.isNotBlank() } ?: frag?.takeIf { it.isNotBlank() } ?: "$host:$port"
        val label = if (tls == "tls") "VMESS+TLS" else "VMESS"
        return ParsedCustomProxy(
            kind = ProxyTransportKind.XRAY,
            protocolLabel = label,
            displayName = ps,
            host = host,
            port = port,
            xrayOutboundJson = outbound.toString()
        )
    }

    private fun parseTrojan(text: String): ParsedCustomProxy {
        val (noFrag, frag) = splitFragment(text)
        val uri = URI(noFrag)
        val password = uri.rawUserInfo?.takeIf { it.isNotBlank() }?.let { urlDecode(it) }
            ?: throw IllegalArgumentException("Trojan URI missing password.")
        val host = uri.host ?: throw IllegalArgumentException("Trojan URI missing host.")
        val port = if (uri.port > 0) uri.port else 443
        validatePort(port)
        val params = parseQuery(uri.rawQuery).toMutableMap()
        if (!params.containsKey("security")) params["security"] = "tls"

        val settings = JSONObject()
            .put("address", host)
            .put("port", port)
            .put("password", password)

        val outbound = JSONObject()
            .put("protocol", "trojan")
            .put("settings", settings)
            .put("streamSettings", buildStreamSettings(params, defaultHost = host))

        return ParsedCustomProxy(
            kind = ProxyTransportKind.XRAY,
            protocolLabel = "TROJAN",
            displayName = frag?.takeIf { it.isNotBlank() } ?: "$host:$port",
            host = host,
            port = port,
            xrayOutboundJson = outbound.toString()
        )
    }

    private fun parseShadowsocks(text: String): ParsedCustomProxy {
        val (noFrag, frag) = splitFragment(text)
        val body = noFrag.substring(5).trim()
        if (body.isEmpty()) throw IllegalArgumentException("Shadowsocks URI is empty.")

        val method: String
        val password: String
        val host: String
        val port: Int

        if (body.contains('@')) {
            val atIdx = body.lastIndexOf('@')
            val userPart = body.substring(0, atIdx)
            val hostPartRaw = body.substring(atIdx + 1)
            val hostPart = hostPartRaw.substringBefore('?').substringBefore('/')
            val (h, p) = splitHostPort(hostPart)
            host = h
            port = p

            val decodedCreds = if (userPart.contains(':')) {
                userPart
            } else {
                String(decodeBase64Flexible(userPart), StandardCharsets.UTF_8)
            }
            val colonIdx = decodedCreds.indexOf(':')
            if (colonIdx <= 0) throw IllegalArgumentException("Shadowsocks credentials invalid.")
            method = decodedCreds.substring(0, colonIdx)
            password = decodedCreds.substring(colonIdx + 1)
        } else {
            val decoded = String(decodeBase64Flexible(body.substringBefore('?')), StandardCharsets.UTF_8)
            val atIdx = decoded.lastIndexOf('@')
            if (atIdx <= 0) throw IllegalArgumentException("Shadowsocks URI missing host separator.")
            val creds = decoded.substring(0, atIdx)
            val colonIdx = creds.indexOf(':')
            if (colonIdx <= 0) throw IllegalArgumentException("Shadowsocks credentials invalid.")
            method = creds.substring(0, colonIdx)
            password = creds.substring(colonIdx + 1)
            val (h, p) = splitHostPort(decoded.substring(atIdx + 1))
            host = h
            port = p
        }

        validatePort(port)
        val settings = JSONObject()
            .put("address", host)
            .put("port", port)
            .put("method", method)
            .put("password", password)

        val outbound = JSONObject()
            .put("protocol", "shadowsocks")
            .put("settings", settings)

        return ParsedCustomProxy(
            kind = ProxyTransportKind.XRAY,
            protocolLabel = "SS",
            displayName = frag?.takeIf { it.isNotBlank() } ?: "$host:$port",
            host = host,
            port = port,
            xrayOutboundJson = outbound.toString()
        )
    }

    private fun parseRawJson(text: String): ParsedCustomProxy {
        val obj = JSONObject(text)
        return when {
            obj.has("outbounds") && obj.getJSONArray("outbounds").length() > 0 -> {
                val first = obj.getJSONArray("outbounds").optJSONObject(0)
                val proto = first?.optString("protocol")?.uppercase(Locale.US)?.ifBlank { "JSON" } ?: "JSON"
                ParsedCustomProxy(
                    kind = ProxyTransportKind.XRAY,
                    protocolLabel = proto,
                    displayName = "Custom Xray JSON",
                    rawXrayConfigJson = obj.toString()
                )
            }
            obj.has("protocol") -> {
                val proto = obj.optString("protocol").uppercase(Locale.US).ifBlank { "JSON" }
                ParsedCustomProxy(
                    kind = ProxyTransportKind.XRAY,
                    protocolLabel = proto,
                    displayName = "Custom $proto Outbound",
                    xrayOutboundJson = obj.toString()
                )
            }
            else -> throw IllegalArgumentException("JSON must be an Xray config with 'outbounds' or an outbound with 'protocol'.")
        }
    }

    private fun buildStreamSettings(params: Map<String, String>, defaultHost: String): JSONObject {
        val rawNet = params["type"]?.lowercase(Locale.US)?.ifBlank { "tcp" } ?: "tcp"
        val network = when (rawNet) {
            "raw" -> "tcp"
            "h2" -> "http"
            else -> rawNet
        }
        val security = params["security"]?.lowercase(Locale.US)?.ifBlank { "none" } ?: "none"

        val stream = JSONObject()
            .put("network", network)
            .put("security", security)

        val sni = params["sni"]?.ifBlank { null } ?: params["host"]?.ifBlank { null } ?: defaultHost
        val fp = params["fp"]?.ifBlank { null } ?: "chrome"
        val alpnList = params["alpn"]?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() } ?: emptyList()
        val allowInsecure = params["allowInsecure"]?.let { it == "1" || it.equals("true", true) } ?: false

        when (security) {
            "tls" -> {
                val tls = JSONObject()
                    .put("serverName", sni)
                    .put("fingerprint", fp)
                if (alpnList.isNotEmpty()) tls.put("alpn", JSONArray(alpnList))
                if (allowInsecure) tls.put("allowInsecure", true)
                stream.put("tlsSettings", tls)
            }
            "reality" -> {
                val reality = JSONObject()
                    .put("serverName", sni)
                    .put("fingerprint", fp)
                    .put("publicKey", params["pbk"] ?: "")
                    .put("shortId", params["sid"] ?: "")
                    .put("spiderX", params["spx"] ?: "/")
                stream.put("realitySettings", reality)
            }
        }

        when (network) {
            "ws" -> {
                val ws = JSONObject().put("path", params["path"]?.ifBlank { "/" } ?: "/")
                params["host"]?.takeIf { it.isNotBlank() }?.let { ws.put("host", it) }
                stream.put("wsSettings", ws)
            }
            "grpc" -> {
                val grpc = JSONObject()
                    .put("serviceName", params["serviceName"] ?: params["path"] ?: "")
                val mode = params["mode"]?.lowercase(Locale.US)
                if (mode == "multi") grpc.put("multiMode", true)
                stream.put("grpcSettings", grpc)
            }
            "httpupgrade" -> {
                val hu = JSONObject().put("path", params["path"]?.ifBlank { "/" } ?: "/")
                params["host"]?.takeIf { it.isNotBlank() }?.let { hu.put("host", it) }
                stream.put("httpupgradeSettings", hu)
            }
            "xhttp", "splithttp" -> {
                stream.put("network", "xhttp")
                val xh = JSONObject().put("path", params["path"]?.ifBlank { "/" } ?: "/")
                params["host"]?.takeIf { it.isNotBlank() }?.let { xh.put("host", it) }
                params["mode"]?.takeIf { it.isNotBlank() }?.let { xh.put("mode", it) }
                stream.put("xhttpSettings", xh)
            }
            "http" -> {
                val http = JSONObject().put("path", params["path"]?.ifBlank { "/" } ?: "/")
                params["host"]?.takeIf { it.isNotBlank() }?.let {
                    http.put("host", JSONArray().put(it))
                }
                stream.put("httpSettings", http)
            }
            "tcp" -> {
                val headerType = params["headerType"]?.lowercase(Locale.US)
                if (headerType == "http") {
                    val hostArr = params["host"]?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() } ?: emptyList()
                    val pathVal = params["path"]?.ifBlank { "/" } ?: "/"
                    val reqHeaders = JSONObject().put("Host", JSONArray(hostArr.ifEmpty { listOf(defaultHost) }))
                    val req = JSONObject()
                        .put("path", JSONArray().put(pathVal))
                        .put("headers", reqHeaders)
                    stream.put(
                        "tcpSettings",
                        JSONObject().put(
                            "header",
                            JSONObject().put("type", "http").put("request", req)
                        )
                    )
                }
            }
        }
        return stream
    }

    private fun splitFragment(input: String): Pair<String, String?> {
        val idx = input.indexOf('#')
        if (idx < 0) return input to null
        val before = input.substring(0, idx)
        val frag = urlDecode(input.substring(idx + 1))
        return before to frag
    }

    private fun parseQuery(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val map = LinkedHashMap<String, String>()
        for (pair in rawQuery.split('&')) {
            if (pair.isEmpty()) continue
            val eq = pair.indexOf('=')
            if (eq >= 0) {
                map[urlDecode(pair.substring(0, eq))] = urlDecode(pair.substring(eq + 1))
            } else {
                map[urlDecode(pair)] = ""
            }
        }
        return map
    }

    private fun splitHostPort(hostPort: String): Pair<String, Int> {
        if (hostPort.startsWith('[')) {
            val close = hostPort.indexOf(']')
            if (close < 0) throw IllegalArgumentException("Invalid IPv6 host.")
            val host = hostPort.substring(1, close)
            val portStr = hostPort.substring(close + 1).removePrefix(":")
            val port = portStr.toIntOrNull() ?: throw IllegalArgumentException("Invalid port.")
            return host to port
        }
        val colon = hostPort.lastIndexOf(':')
        if (colon <= 0) throw IllegalArgumentException("Missing port in host:port.")
        val host = hostPort.substring(0, colon)
        val port = hostPort.substring(colon + 1).toIntOrNull() ?: throw IllegalArgumentException("Invalid port.")
        return host to port
    }

    private fun validatePort(port: Int) {
        if (port !in 1..65535) throw IllegalArgumentException("Port must be between 1 and 65535.")
    }

    private fun urlDecode(value: String): String =
        try {
            URLDecoder.decode(value.replace("+", "%2B"), StandardCharsets.UTF_8.name())
        } catch (_: Exception) {
            value
        }

    private fun decodeBase64Flexible(input: String): ByteArray {
        val cleaned = input.trim().replace("\r", "").replace("\n", "")
            .replace('-', '+').replace('_', '/')
        val padded = when (cleaned.length % 4) {
            2 -> "$cleaned=="
            3 -> "$cleaned="
            else -> cleaned
        }
        return Base64.getDecoder().decode(padded)
    }
}
