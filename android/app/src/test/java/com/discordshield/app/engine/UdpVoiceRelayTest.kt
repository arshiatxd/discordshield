package com.discordshield.app.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class UdpVoiceRelayTest {
    @Test
    fun classifiesDiscordDiscoveryStunDtlsAndQuic() {
        val discovery = ByteArray(74)
        discovery[0] = 0x00; discovery[1] = 0x01; discovery[2] = 0x00; discovery[3] = 0x46
        assertTrue(UdpVoiceRelay.isDiscordDiscovery(discovery))

        val stun = ByteArray(20)
        stun[0] = 0x00; stun[1] = 0x01
        stun[4] = 0x21; stun[5] = 0x12; stun[6] = 0xA4.toByte(); stun[7] = 0x42
        assertTrue(UdpVoiceRelay.isStunPacket(stun))

        val dtls = ByteArray(32)
        dtls[0] = 0x16; dtls[1] = 0xFE.toByte()
        assertTrue(UdpVoiceRelay.isDtlsHandshake(dtls))

        val quic = ByteArray(1200)
        quic[0] = 0xC3.toByte()
        assertTrue(UdpVoiceRelay.isQuicInitial(quic))
        assertFalse(UdpVoiceRelay.isQuicInitial(discovery))
    }

    @Test
    fun roundTripsSocks5UdpHeader() {
        val addr = InetAddress.getByName("162.159.135.232")
        val header = UdpVoiceRelay.buildSocks5UdpHeader(addr, 50001)
        val packet = header + byteArrayOf(1, 2, 3, 4)
        val parsed = UdpVoiceRelay.parseSocks5UdpHeader(packet, packet.size)
        assertNotNull(parsed)
        assertEquals("162.159.135.232", parsed!!.dstHost)
        assertEquals(50001, parsed.dstPort)
        assertEquals(10, parsed.payloadOffset)
    }
}
