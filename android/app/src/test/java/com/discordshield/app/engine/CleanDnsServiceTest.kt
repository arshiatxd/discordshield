package com.discordshield.app.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.Inet4Address
import java.net.InetAddress

class CleanDnsServiceTest {
    @Test
    fun identifiesPoisonedAndCleanIps() {
        assertTrue(CleanDnsService.isPoisonedOrInvalidIPv4(InetAddress.getByName("10.10.34.35")))
        assertTrue(CleanDnsService.isPoisonedOrInvalidIPv4(InetAddress.getByName("195.175.254.2")))
        assertTrue(CleanDnsService.isPoisonedOrInvalidIPv4(InetAddress.getByName("192.168.1.1")))
        assertFalse(CleanDnsService.isPoisonedOrInvalidIPv4(InetAddress.getByName("162.159.135.232")))
        assertFalse(CleanDnsService.isPoisonedOrInvalidIPv4(InetAddress.getByName("34.126.226.51")))
    }

    @Test
    fun matchesManagedDiscordDomains() {
        assertTrue(CleanDnsService.isDiscordManagedDomain("discord.com"))
        assertTrue(CleanDnsService.isDiscordManagedDomain("latency.discord.media"))
        assertTrue(CleanDnsService.isDiscordManagedDomain("rotterdam1234.discord.media"))
        assertTrue(CleanDnsService.isDiscordManagedDomain("stable.dl2.discordapp.net"))
        assertFalse(CleanDnsService.isDiscordManagedDomain("example.com"))
    }

    @Test
    fun roundTripsDnsQueryAndResponse() {
        val query = CleanDnsService.buildDnsQuery("discord.com", 0x1234)
        val question = CleanDnsService.tryExtractQuestion(query)
        assertNotNull(question)
        assertEquals(0x1234, question!!.txId)
        assertEquals("discord.com", question.qname)
        assertEquals(1, question.qtype)

        val cleanIp = InetAddress.getByName("162.159.135.232") as Inet4Address
        val response = CleanDnsService.buildDnsResponse(query, listOf(cleanIp))
        assertNotNull(response)
        val parsed = CleanDnsService.parseCleanIPv4List(response!!, 0x1234)
        assertEquals(listOf(cleanIp), parsed)
    }

    @Test
    fun returnsEmptyNoErrorWhenRequested() {
        val query = CleanDnsService.buildDnsQuery("discord.com", 0x4321)
        val response = CleanDnsService.buildDnsResponse(query, emptyList(), emptyNoError = true)
        assertNotNull(response)
        val parsed = CleanDnsService.parseCleanIPv4List(response!!, 0x4321)
        assertTrue(parsed.isEmpty())
    }
}
