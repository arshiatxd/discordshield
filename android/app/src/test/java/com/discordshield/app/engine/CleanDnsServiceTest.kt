package com.discordshield.app.engine

import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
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
    fun identifiesKnownDiscordEdgeIps() {
        assertTrue(CleanDnsService.isKnownDiscordEdgeIp(InetAddress.getByName("162.159.135.232")))
        assertTrue(CleanDnsService.isKnownDiscordEdgeIp(InetAddress.getByName("162.159.135.234")))
        assertTrue(CleanDnsService.isKnownDiscordEdgeIp(InetAddress.getByName("34.126.226.51")))
        assertTrue(CleanDnsService.isKnownDiscordEdgeIp(InetAddress.getByName("104.18.48.115")))
        assertFalse(CleanDnsService.isKnownDiscordEdgeIp(InetAddress.getByName("142.250.185.78")))
        assertFalse(CleanDnsService.isKnownDiscordEdgeIp(InetAddress.getByName("1.1.1.1")))
    }

    @Test
    fun returnsSubdomainSpecificFallbackPools() {
        val dns = CleanDnsService()

        val gw = dns.getFallbackPool("gateway.discord.gg").mapNotNull { it.hostAddress }.toSet()
        assertTrue(gw.isNotEmpty())
        assertTrue(gw.all { it.endsWith(".234") })

        val cdn = dns.getFallbackPool("cdn.discordapp.com").mapNotNull { it.hostAddress }.toSet()
        assertTrue(cdn.isNotEmpty())
        assertTrue(cdn.all { it.endsWith(".233") })

        val media = dns.getFallbackPool("media.discordapp.net").map { it.hostAddress }.toSet()
        val expectedMedia = setOf(
            "162.159.129.232", "162.159.130.232", "162.159.128.232",
            "162.159.133.232", "162.159.134.232"
        )
        assertEquals(expectedMedia, media)

        val web = dns.getFallbackPool("discord.com").map { it.hostAddress }.toSet()
        assertTrue(web.contains("162.159.135.232"))

        assertTrue(dns.getFallbackPool("google.com").isEmpty())
    }

    @Test
    fun raceResolversReturnsFastestWinnerDespiteStallingSiblings() = runBlocking {
        val dns = CleanDnsService()
        val winnerIp = InetAddress.getByName("162.159.135.232") as Inet4Address
        val start = System.currentTimeMillis()
        val result = dns.raceResolvers(
            timeoutMs = 1500L,
            resolvers = listOf(
                {
                    delay(5000L)
                    listOf(InetAddress.getByName("1.1.1.1") as Inet4Address)
                },
                {
                    throw IllegalStateException("simulated failure")
                },
                {
                    delay(20L)
                    listOf(winnerIp)
                }
            )
        )
        val elapsed = System.currentTimeMillis() - start
        assertEquals(listOf(winnerIp), result)
        assertTrue("Expected fast win, took ${elapsed}ms", elapsed < 400L)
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
