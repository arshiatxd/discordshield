package com.discordshield.app.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class RouteMemoryTest {
    @Test
    fun persistsAndEvictsAfterTwoFailures() {
        var now = 1_000_000L
        val mem = RouteMemory(nowProvider = { now })
        mem.recordSuccess("cell:43211", "IR", "MCI / Irancell / Rightel (Disorder)")

        val loaded = RouteMemory(mem.toJson(), nowProvider = { now })
        val hit = loaded.getRemembered("cell:43211")
        assertNotNull(hit)
        assertEquals("IR", hit?.regionCode)
        assertEquals("MCI / Irancell / Rightel (Disorder)", hit?.strategyLabel)

        loaded.recordFailure("cell:43211", "IR", "MCI / Irancell / Rightel (Disorder)")
        assertNotNull(loaded.getRemembered("cell:43211"))

        loaded.recordFailure("cell:43211", "IR", "MCI / Irancell / Rightel (Disorder)")
        assertNull(loaded.getRemembered("cell:43211"))
    }

    @Test
    fun expiresEntriesPastTtl() {
        var now = 1_000_000L
        val mem = RouteMemory(nowProvider = { now })
        mem.recordSuccess("wifi:192.168.1.1/1.1.1.1", "TR", "TT / BTK (Low-TTL Fake + Split)")
        assertNotNull(mem.getRemembered("wifi:192.168.1.1/1.1.1.1"))

        now += RouteMemory.TTL_MS + 1000L
        assertNull(mem.getRemembered("wifi:192.168.1.1/1.1.1.1"))
    }
}
