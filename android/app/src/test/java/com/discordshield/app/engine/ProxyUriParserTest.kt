package com.discordshield.app.engine

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class ProxyUriParserTest {
    @Test
    fun parsesVlessRealityAndBuildsConfig() {
        val uri = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=TESTKEY&sid=01ab&type=tcp#MyNode"
        val res = ProxyUriParser.parse(uri)
        assertTrue(res.isSuccess)
        val parsed = res.getOrThrow()
        assertEquals(ProxyTransportKind.XRAY, parsed.kind)
        assertEquals("VLESS+REALITY", parsed.protocolLabel)
        assertEquals("MyNode", parsed.displayName)

        val cfg = JSONObject(ProxyUriParser.buildXrayConfig(parsed, 10808))
        val out = cfg.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("vless", out.getString("protocol"))
        assertEquals("proxy", out.getString("tag"))
        val settings = out.getJSONObject("settings")
        assertEquals("example.com", settings.getString("address"))
        assertEquals(443, settings.getInt("port"))
        assertEquals("xtls-rprx-vision", settings.getString("flow"))
        val reality = out.getJSONObject("streamSettings").getJSONObject("realitySettings")
        assertEquals("www.cloudflare.com", reality.getString("serverName"))
        assertEquals("TESTKEY", reality.getString("publicKey"))
        assertEquals("01ab", reality.getString("shortId"))
    }

    @Test
    fun parsesVlessWsAndGrpc() {
        val wsUri = "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443?security=tls&type=ws&host=ws.example.com&path=%2Ftunnel&sni=ws.example.com#WS"
        val wsParsed = ProxyUriParser.parse(wsUri).getOrThrow()
        val wsOut = JSONObject(wsParsed.xrayOutboundJson!!)
        assertEquals("ws", wsOut.getJSONObject("streamSettings").getString("network"))
        assertEquals("/tunnel", wsOut.getJSONObject("streamSettings").getJSONObject("wsSettings").getString("path"))

        val grpcUri = "vless://11111111-2222-3333-4444-555555555555@grpc.example.com:443?security=tls&type=grpc&serviceName=svc&mode=multi#GRPC"
        val grpcParsed = ProxyUriParser.parse(grpcUri).getOrThrow()
        val grpcOut = JSONObject(grpcParsed.xrayOutboundJson!!)
        assertEquals("grpc", grpcOut.getJSONObject("streamSettings").getString("network"))
        assertEquals("svc", grpcOut.getJSONObject("streamSettings").getJSONObject("grpcSettings").getString("serviceName"))
        assertTrue(grpcOut.getJSONObject("streamSettings").getJSONObject("grpcSettings").getBoolean("multiMode"))
    }

    @Test
    fun parsesVmessBase64() {
        val json = """{"v":"2","ps":"VMessNode","add":"vm.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","type":"none","host":"vm.example.com","path":"/ws","tls":"tls","sni":"vm.example.com"}"""
        val b64 = Base64.getEncoder().encodeToString(json.toByteArray(Charsets.UTF_8))
        val parsed = ProxyUriParser.parse("vmess://$b64").getOrThrow()
        assertEquals(ProxyTransportKind.XRAY, parsed.kind)
        assertEquals("VMESS+TLS", parsed.protocolLabel)
        assertEquals("VMessNode", parsed.displayName)
        val out = JSONObject(parsed.xrayOutboundJson!!)
        assertEquals("vmess", out.getString("protocol"))
    }

    @Test
    fun parsesTrojanAndShadowsocksVariants() {
        val trojan = ProxyUriParser.parse("trojan://secret@tj.example.com:443?sni=tj.example.com&type=tcp#TJ").getOrThrow()
        assertEquals("TROJAN", trojan.protocolLabel)
        assertEquals("TJ", trojan.displayName)
        assertEquals("trojan", JSONObject(trojan.xrayOutboundJson!!).getString("protocol"))

        val sipCreds = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("aes-256-gcm:pass123".toByteArray(Charsets.UTF_8))
        val ssSip = ProxyUriParser.parse("ss://$sipCreds@ss.example.com:8388#SS1").getOrThrow()
        assertEquals("SS", ssSip.protocolLabel)
        assertEquals("ss.example.com", ssSip.host)
        assertEquals(8388, ssSip.port)

        val legacyPayload = Base64.getEncoder()
            .encodeToString("chacha20-ietf-poly1305:pw456@ss2.example.com:9000".toByteArray(Charsets.UTF_8))
        val ssLegacy = ProxyUriParser.parse("ss://$legacyPayload#SS2").getOrThrow()
        assertEquals("SS", ssLegacy.protocolLabel)
        assertEquals("ss2.example.com", ssLegacy.host)
        assertEquals(9000, ssLegacy.port)
    }

    @Test
    fun parsesSocks5AndHttpProxies() {
        val s5 = ProxyUriParser.parse("socks5://127.0.0.1:10808#LocalV2Ray").getOrThrow()
        assertEquals(ProxyTransportKind.SOCKS5, s5.kind)
        assertEquals("127.0.0.1", s5.host)
        assertEquals(10808, s5.port)
        assertEquals("LocalV2Ray", s5.displayName)

        val s5Auth = ProxyUriParser.parse("socks5://alice:p%40ss@proxy.example.com:1080").getOrThrow()
        assertEquals("alice", s5Auth.username)
        assertEquals("p@ss", s5Auth.password)

        val http = ProxyUriParser.parse("http://bob:pw@http.example.com:8080#Corp").getOrThrow()
        assertEquals(ProxyTransportKind.HTTP, http.kind)
        assertEquals("bob", http.username)
        assertEquals("pw", http.password)
        assertEquals(8080, http.port)
    }

    @Test
    fun parsesRawJsonAndRejectsInvalidUris() {
        val raw = """{"outbounds":[{"protocol":"freedom","settings":{}}]}"""
        val parsed = ProxyUriParser.parse(raw).getOrThrow()
        assertEquals(ProxyTransportKind.XRAY, parsed.kind)
        assertNotNull(ProxyUriParser.buildXrayConfig(parsed, 10809))

        assertTrue(ProxyUriParser.parse("").isFailure)
        assertTrue(ProxyUriParser.parse("ftp://example.com:21").isFailure)
        assertTrue(ProxyUriParser.parse("vless://missing-host").isFailure)
        assertTrue(ProxyUriParser.parse("{}").isFailure)
    }
}
