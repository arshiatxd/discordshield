package com.discordshield.app.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder

class TelegramMtProxyRelayTest {
    @Test
    fun mapsIpv4AndIpv6DataCenters() {
        assertEquals(1, TelegramMtProxyRelay.dcForAddress(InetAddress.getByName("149.154.175.53")))
        assertEquals(2, TelegramMtProxyRelay.dcForAddress(InetAddress.getByName("149.154.167.51")))
        assertEquals(-2, TelegramMtProxyRelay.dcForAddress(InetAddress.getByName("149.154.167.151")))
        assertEquals(4, TelegramMtProxyRelay.dcForAddress(InetAddress.getByName("149.154.167.91")))
        assertEquals(5, TelegramMtProxyRelay.dcForAddress(InetAddress.getByName("91.108.56.130")))
        assertEquals(2, TelegramMtProxyRelay.dcForAddress(InetAddress.getByName("2001:67c:4e8:f002::a")))
        assertEquals(0, TelegramMtProxyRelay.dcForAddress(InetAddress.getByName("1.1.1.1")))
    }

    @Test
    fun parsesOnlyValidPlainPublicIpv4Proxies() {
        val sample = """
            https://t.me/proxy?server=62.60.184.137&port=2096&secret=79e344818749bd7ac519130220c25d09
            tg://proxy?server=85.133.196.85&port=8443&secret=104462821249bd7ac519130220c25d09
            https://t.me/proxy?server=3etare.co.uk&port=8443&secret=79e344818749bd7ac519130220c25d09
            https://t.me/proxy?server=5.222.195.110&port=8443&secret=dd104462821249bd7ac519130220c25d09
            https://t.me/proxy?server=192.168.1.10&port=443&secret=79e344818749bd7ac519130220c25d09
            https://t.me/proxy?server=149.154.167.51&port=443&secret=79e344818749bd7ac519130220c25d09
        """.trimIndent()
        val parsed = TelegramMtProxyRelay.parseList(sample)
        assertEquals(2, parsed.size)
        assertEquals("62.60.184.137", parsed[0].server)
        assertEquals(2096, parsed[0].port)
        assertEquals("85.133.196.85", parsed[1].server)
    }

    @Test
    fun bailsOutImmediatelyOnTlsClientHelloPrefix() {
        val tlsBytes = byteArrayOf(0x16, 0x03, 0x01, 0x02, 0x00)
        val hdr = TelegramMtProxyRelay.readClientHeader(ByteArrayInputStream(tlsBytes))
        assertFalse(hdr.eof)
        assertEquals(0, hdr.mode)
        assertEquals(4, hdr.prefix.size)
    }

    @Test
    fun obfuscated2BeginRoundTripsWithReadClientHeader() {
        val out = ByteArrayOutputStream()
        val (tx, _) = TelegramMtProxyRelay.begin(out, dc = 2, mode = TelegramMtProxyRelay.MODE_ABRIDGED, secret = ByteArray(0))
        val header = out.toByteArray()
        assertEquals(64, header.size)

        val parsed = TelegramMtProxyRelay.readClientHeader(ByteArrayInputStream(header))
        assertFalse(parsed.eof)
        assertEquals(TelegramMtProxyRelay.MODE_ABRIDGED, parsed.mode)
        assertNotNull(parsed.incoming)
        assertNotNull(parsed.outgoing)

        val plain = "hello-mtproto".toByteArray(Charsets.UTF_8)
        val wire = tx.update(plain) ?: ByteArray(0)
        val recovered = parsed.incoming!!.update(wire) ?: ByteArray(0)
        assertEquals("hello-mtproto", String(recovered, Charsets.UTF_8))
    }

    @Test
    fun reqPqPacketAndResPqDetectionWork() {
        val req = TelegramMtProxyRelay.buildReqPqPacket(1_700_000_000_123L, includeMarker = true)
        assertEquals(42, req.size)
        assertEquals(0xEF, req[0].toInt() and 0xFF)
        assertEquals(10, req[1].toInt() and 0xFF)

        val res = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN)
        res.putInt(20, 0x05162463)
        assertTrue(TelegramMtProxyRelay.isResPq(res.array()))
        assertFalse(TelegramMtProxyRelay.isResPq(ByteArray(16)))
    }
}
