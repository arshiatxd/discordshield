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
    fun dropsQuicOnlyForDiscordTargets() {
        val quic = ByteArray(1200)
        quic[0] = 0xC3.toByte()
        assertTrue(UdpVoiceRelay.shouldDropQuic("discord.com", 443, quic))
        assertTrue(UdpVoiceRelay.shouldDropQuic("gateway.discord.gg", 443, quic))
        assertTrue(UdpVoiceRelay.shouldDropQuic("162.159.135.232", 443, quic))
        assertFalse(UdpVoiceRelay.shouldDropQuic("www.google.com", 443, quic))
        assertFalse(UdpVoiceRelay.shouldDropQuic("142.250.185.78", 443, quic))
        assertFalse(UdpVoiceRelay.shouldDropQuic("discord.com", 50001, quic))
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

    @Test
    fun parsesDomainNameSocks5UdpHeader() {
        val domain = "rotterdam123.discord.media".toByteArray(Charsets.US_ASCII)
        val packet = ByteArray(4 + 1 + domain.size + 2 + 4)
        packet[3] = 0x03
        packet[4] = domain.size.toByte()
        System.arraycopy(domain, 0, packet, 5, domain.size)
        val portOff = 5 + domain.size
        packet[portOff] = (50001 shr 8).toByte()
        packet[portOff + 1] = (50001 and 0xFF).toByte()

        val parsed = UdpVoiceRelay.parseSocks5UdpHeader(packet, packet.size)
        assertNotNull(parsed)
        assertEquals("rotterdam123.discord.media", parsed!!.dstHost)
        assertEquals(50001, parsed.dstPort)
        assertEquals(portOff + 2, parsed.payloadOffset)
    }
}
