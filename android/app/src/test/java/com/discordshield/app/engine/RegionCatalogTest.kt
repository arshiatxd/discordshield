package com.discordshield.app.engine

import com.discordshield.app.model.TlsFragmentMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RegionCatalogTest {
    @Test
    fun containsAllNineRegions() {
        val codes = RegionCatalog.all.map { it.code }
        assertEquals(listOf("AUTO", "IR", "TR", "RU", "AE", "EG", "PK", "BY", "GL"), codes)
    }

    @Test
    fun detectsRegionsByTimezone() {
        assertEquals("IR", RegionCatalog.detectLocalRegion("Asia/Tehran", "US"))
        assertEquals("TR", RegionCatalog.detectLocalRegion("Europe/Istanbul", "US"))
        assertEquals("RU", RegionCatalog.detectLocalRegion("Europe/Moscow", "US"))
        assertEquals("BY", RegionCatalog.detectLocalRegion("Europe/Minsk", "US"))
        assertEquals("EG", RegionCatalog.detectLocalRegion("Africa/Cairo", "US"))
        assertEquals("PK", RegionCatalog.detectLocalRegion("Asia/Karachi", "US"))
        assertEquals("AE", RegionCatalog.detectLocalRegion("Asia/Dubai", "US"))
    }

    @Test
    fun everyRegionStrategyIsDualStackAndHasCellularOptions() {
        val iran = RegionCatalog.find("IR")
        assertTrue(iran.strategies.any { it.fragmentMode == TlsFragmentMode.SNI_TIMED })
        assertTrue(iran.strategies.any { it.fragmentMode == TlsFragmentMode.MICRO_TIMED })

        for (region in RegionCatalog.all.filter { it.code != RegionCatalog.AUTO_CODE }) {
            assertTrue(region.strategies.isNotEmpty())
            assertTrue("Missing cellular strategy for ${region.code}", region.strategies.any { it.cellularFriendly })

            val orderedCell = RegionCatalog.orderedStrategies(region, preferCellular = true)
            assertTrue(orderedCell.first().cellularFriendly)
            assertEquals(region.strategies.size, orderedCell.size)

            val orderedBroadband = RegionCatalog.orderedStrategies(region, preferCellular = false)
            assertFalse("Broadband must try non-cellular strategy first for ${region.code}", orderedBroadband.first().cellularFriendly)
            assertEquals(region.strategies.size, orderedBroadband.size)

            for (strategy in region.strategies) {
                if (strategy.fragmentMode != TlsFragmentMode.NONE) continue
                val joined = strategy.proxyArgs.joinToString(" ")
                assertTrue(joined.contains("-L 3"))
                assertFalse(joined.contains("-Q orig"))
                assertFalse(joined.contains("-I 0.0.0.0"))
            }
        }
    }
}
