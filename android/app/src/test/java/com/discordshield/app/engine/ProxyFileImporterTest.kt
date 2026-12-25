package com.discordshield.app.engine

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.zip.GZIPOutputStream

class ProxyFileImporterTest {
    @Test
    fun importsPlainUriAndIgnoresForwardedTelegramLink() {
        val shared = """
            Check updates at https://t.me/mychannel
            Server config: (vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?security=reality&pbk=PUBKEY&sid=aa11&sni=www.cloudflare.com&type=tcp#EdgeNode)
        """.trimIndent()
        val result = ProxyFileImporter.importText(shared, "Shared text")
        assertTrue(result.isSuccess)
        val data = result.getOrThrow()
        assertEquals(1, data.entries.size)
        assertEquals("EdgeNode", data.entries[0].label)
        assertEquals("VLESS+REALITY", data.entries[0].protocolLabel)
        assertTrue(ProxyUriParser.parse(data.entries[0].uriOrJson).isSuccess)
    }

    @Test
    fun importsBase64MultiUriSubscription() {
        val sub = listOf(
            "vless://11111111-2222-3333-4444-555555555555@one.example.com:443?security=tls&type=ws&path=%2Fws#NodeOne",
            "trojan://secretpw@two.example.com:443?sni=two.example.com#NodeTwo"
        ).joinToString("\n")
        val encoded = Base64.getEncoder().encodeToString(sub.toByteArray(StandardCharsets.UTF_8))
        val res = ProxyFileImporter.importBytes(encoded.toByteArray(StandardCharsets.UTF_8), "provider.sub")
        assertTrue(res.isSuccess)
        val entries = res.getOrThrow().entries
        assertEquals(2, entries.size)
        assertEquals("NodeOne", entries[0].label)
        assertEquals("NodeTwo", entries[1].label)
        assertEquals("TROJAN", entries[1].protocolLabel)
    }

    @Test
    fun importsXrayFullConfigAndSingleOutbound() {
        val full = """
            {
              "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "proxy", "protocol": "vless", "settings": {"address": "xr.example.com", "port": 443, "id": "11111111-2222-3333-4444-555555555555"}}
              ]
            }
        """.trimIndent()
        val fullRes = ProxyFileImporter.importBytes(full.toByteArray(StandardCharsets.UTF_8), "xray.json")
        assertTrue(fullRes.isSuccess)
        assertEquals("VLESS", fullRes.getOrThrow().entries[0].protocolLabel)

        val single = """{"protocol":"trojan","settings":{"address":"tj.example.com","port":443,"password":"pw"}}"""
        val singleRes = ProxyFileImporter.importBytes(single.toByteArray(StandardCharsets.UTF_8), "outbound.json")
        assertTrue(singleRes.isSuccess)
        assertEquals("TROJAN", singleRes.getOrThrow().entries[0].protocolLabel)
    }

    @Test
    fun convertsSingboxJsonOutboundsToValidXrayConfigs() {
        val singbox = """
            {
              "outbounds": [
                {
                  "type": "vless",
                  "tag": "SB-Reality",
                  "server": "sb.example.com",
                  "server_port": 443,
                  "uuid": "11111111-2222-3333-4444-555555555555",
                  "flow": "xtls-rprx-vision",
                  "tls": {
                    "enabled": true,
                    "server_name": "www.microsoft.com",
                    "utls": {"enabled": true, "fingerprint": "chrome"},
                    "reality": {"enabled": true, "public_key": "SBKEY", "short_id": "12ab"}
                  }
                },
                {
                  "type": "trojan",
                  "tag": "SB-WS",
                  "server": "ws.example.com",
                  "server_port": 8443,
                  "password": "secret",
                  "tls": {"enabled": true, "server_name": "cdn.example.com"},
                  "transport": {"type": "ws", "path": "/ray", "headers": {"Host": "cdn.example.com"}}
                }
              ]
            }
        """.trimIndent()
        val res = ProxyFileImporter.importBytes(singbox.toByteArray(StandardCharsets.UTF_8), "singbox.json")
        assertTrue(res.isSuccess)
        val entries = res.getOrThrow().entries
        assertEquals(2, entries.size)
        val parsed0 = ProxyUriParser.parse(entries[0].uriOrJson).getOrThrow()
        assertEquals("SB-Reality", parsed0.displayName)
        assertEquals("VLESS+REALITY", parsed0.protocolLabel)
        val xray0 = JSONObject(ProxyUriParser.buildXrayConfig(parsed0, 10810))
        assertEquals("vless", xray0.getJSONArray("outbounds").getJSONObject(0).getString("protocol"))
        val parsed1 = ProxyUriParser.parse(entries[1].uriOrJson).getOrThrow()
        assertEquals("SB-WS", parsed1.displayName)
        assertEquals("TROJAN", parsed1.protocolLabel)
    }

    @Test
    fun parsesClashYamlBlockAndFlowStyles() {
        val yaml = """
            proxies:
              - name: ClashVless
                type: vless
                server: cv.example.com
                port: 443
                uuid: 11111111-2222-3333-4444-555555555555
                tls: true
                servername: cv.example.com
                network: ws
                ws-opts:
                  path: /clash
                  headers:
                    Host: cv.example.com
              - { name: ClashSS, type: ss, server: cs.example.com, port: 8388, cipher: aes-256-gcm, password: pword }
              - { name: ClashTrojan, type: trojan, server: ct.example.com, port: 443, password: tpass, sni: ct.example.com }
        """.trimIndent()
        val res = ProxyFileImporter.importBytes(yaml.toByteArray(StandardCharsets.UTF_8), "clash.yaml")
        assertTrue(res.isSuccess)
        val entries = res.getOrThrow().entries
        assertEquals(3, entries.size)
        assertEquals("ClashVless", entries[0].label)
        assertEquals("VLESS+TLS", entries[0].protocolLabel)
        assertEquals("ClashSS", entries[1].label)
        assertEquals("SS", entries[1].protocolLabel)
        assertEquals("ClashTrojan", entries[2].label)
        assertEquals("TROJAN", entries[2].protocolLabel)
    }

    @Test
    fun handlesEncryptedAndPlaintextNpvtGracefully() {
        val binaryNpvt = byteArrayOf(0x4E, 0x50, 0x56, 0x54, 0x00, 0x01, 0x02, 0x18, 0x7F, 0x05, 0x00)
        val binRes = ProxyFileImporter.importBytes(binaryNpvt, "locked.npvt")
        assertTrue(binRes.isFailure)
        assertTrue(binRes.exceptionOrNull()!!.message!!.contains("NapsternetV"))

        val b64BinaryNpvt = Base64.getEncoder().encodeToString(binaryNpvt)
        val b64Res = ProxyFileImporter.importBytes(b64BinaryNpvt.toByteArray(StandardCharsets.UTF_8), "wrapped.npvt")
        assertTrue(b64Res.isFailure)
        assertTrue(b64Res.exceptionOrNull()!!.message!!.contains("NapsternetV"))

        val plainNpvt = "vless://11111111-2222-3333-4444-555555555555@ok.example.com:443?security=tls#PlainNpvt"
        val plainRes = ProxyFileImporter.importBytes(plainNpvt.toByteArray(StandardCharsets.UTF_8), "config.npvt")
        assertTrue(plainRes.isSuccess)
        assertEquals("PlainNpvt", plainRes.getOrThrow().entries[0].label)
    }

    @Test
    fun rejectsEmptyAndOversizedFiles() {
        assertTrue(ProxyFileImporter.importBytes(ByteArray(0), "empty.txt").isFailure)
        assertTrue(ProxyFileImporter.importBytes(ByteArray(ProxyFileImporter.MAX_FILE_BYTES + 1), "huge.json").isFailure)
    }

    @Test
    fun importsGzippedSubscriptionDoubleBase64UrlEncodedAndSip008() {
        val raw = "vless://11111111-2222-3333-4444-555555555555@gz.example.com:22222?encryption=none&security=none&type=tcp#PlainGzip"
        val gzOut = ByteArrayOutputStream()
        GZIPOutputStream(gzOut).use { it.write(raw.toByteArray(StandardCharsets.UTF_8)) }
        val gzRes = ProxyFileImporter.importBytes(gzOut.toByteArray(), "config.sub.gz")
        assertTrue(gzRes.isSuccess)
        assertEquals("PlainGzip", gzRes.getOrThrow().entries[0].label)

        val once = Base64.getEncoder().encodeToString(raw.toByteArray(StandardCharsets.UTF_8))
        val twice = Base64.getEncoder().encodeToString(once.toByteArray(StandardCharsets.UTF_8))
        val b64Res = ProxyFileImporter.importBytes(twice.toByteArray(StandardCharsets.UTF_8), "double.sub")
        assertTrue(b64Res.isSuccess)
        assertEquals("PlainGzip", b64Res.getOrThrow().entries[0].label)

        val urlEncoded = "vless%3A%2F%2F11111111-2222-3333-4444-555555555555%40url.example.com%3A443%3Fsecurity%3Dtls%23UrlNode"
        val urlRes = ProxyFileImporter.importText(urlEncoded, "Shared link")
        assertTrue(urlRes.isSuccess)
        assertEquals("UrlNode", urlRes.getOrThrow().entries[0].label)

        val sip008 = """{"version":1,"servers":[{"remarks":"SipNode","server":"ss.example.com","server_port":8388,"method":"aes-256-gcm","password":"pw"}]}"""
        val sipRes = ProxyFileImporter.importBytes(sip008.toByteArray(StandardCharsets.UTF_8), "sip008.json")
        assertTrue(sipRes.isSuccess)
        assertEquals("SipNode", sipRes.getOrThrow().entries[0].label)
        assertEquals("SS", sipRes.getOrThrow().entries[0].protocolLabel)
    }
}
