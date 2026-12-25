package com.discordshield.app.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.util.zip.CRC32

class VoiceDecoyBuilderTest {
    @Test
    fun buildQuicInitialProducesExact1200ByteV1Packet() {
        val pkt = VoiceDecoyBuilder.buildQuicInitial("www.digikala.com")
        assertEquals(1200, pkt.size)
        assertEquals(0xC0, pkt[0].toInt() and 0xC0)
        val version = ByteBuffer.wrap(pkt, 1, 4).int
        assertEquals(1, version)
    }

    @Test
    fun pickSniForRegionReturnsExpectedPools() {
        val irSet = setOf(
            "www.digikala.com", "www.aparat.com", "divar.ir",
            "snapp.ir", "torob.com", "www.arvancloud.ir"
        )
        val ruSet = setOf("yandex.ru", "vk.com", "ozon.ru", "mail.ru", "rutube.ru")
        val glSet = setOf("www.google.com", "www.cloudflare.com", "cdn.jsdelivr.net")
        assertTrue(irSet.contains(VoiceDecoyBuilder.pickSniForRegion("IR")))
        assertTrue(ruSet.contains(VoiceDecoyBuilder.pickSniForRegion("RU")))
        assertTrue(glSet.contains(VoiceDecoyBuilder.pickSniForRegion("TR")))
    }

    @Test
    fun buildStunBindingRequestHasValidMagicAndFingerprint() {
        val pkt = VoiceDecoyBuilder.buildStunBindingRequest()
        assertTrue(pkt.size >= 48)
        assertEquals(0x00, pkt[0].toInt() and 0xFF)
        assertEquals(0x01, pkt[1].toInt() and 0xFF)
        val bodyLen = ByteBuffer.wrap(pkt, 2, 2).short.toInt() and 0xFFFF
        assertEquals(pkt.size - 20, bodyLen)
        assertEquals(0x2112A442, ByteBuffer.wrap(pkt, 4, 4).int)

        val fpOffset = pkt.size - 8
        assertEquals(0x8028, ByteBuffer.wrap(pkt, fpOffset, 2).short.toInt() and 0xFFFF)
        assertEquals(4, ByteBuffer.wrap(pkt, fpOffset + 2, 2).short.toInt() and 0xFFFF)
        val expectedCrc = (CRC32().apply { update(pkt, 0, fpOffset) }.value xor 0x5354554EL).toInt()
        val actualFp = ByteBuffer.wrap(pkt, fpOffset + 4, 4).int
        assertEquals(expectedCrc, actualFp)
    }
}
