package com.discordshield.app.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DiagnosticTrackerTest {
    @Test
    fun sanitizesSecretsAndUuids() {
        val raw = "vless://e4514801-0d5a-42ba-869f-39bd605aef9e@51.200.46.120:443?pbk=SECRETKEY&sid=deadbeef&password=pw123 socks5://alice:s3cr3t@1.2.3.4:1080 {\"password\":\"myPass\",\"id\":\"abc-def\"}"
        val clean = DiagnosticTracker.sanitize(raw)
        assertFalse(clean.contains("e4514801-0d5a-42ba-869f-39bd605aef9e"))
        assertFalse(clean.contains("SECRETKEY"))
        assertFalse(clean.contains("deadbeef"))
        assertFalse(clean.contains("pw123"))
        assertFalse(clean.contains("alice:s3cr3t"))
        assertFalse(clean.contains("myPass"))
        assertFalse(clean.contains("abc-def"))
        assertTrue(clean.contains("<uuid>"))
        assertTrue(clean.contains("<redacted>"))
    }

    @Test
    fun capsEventRingBufferAndFormatsConciseXrayError() {
        DiagnosticTracker.clearForTest()
        for (i in 1..75) {
            DiagnosticTracker.recordEvent("TEST", "event $i")
        }
        val events = DiagnosticTracker.snapshotEvents()
        assertEquals(60, events.size)
        assertTrue(events.last().contains("event 75"))

        val rawXray = "Failed to start: main: failed to load config files: [/data/user/0/app/cache/xray_42315.json] > infra/conf: failed to build outbound config with tag proxy > infra/conf: vless without TLS is prohibited"
        val concise = XrayRunner.formatConciseError(rawXray)
        assertEquals("vless without TLS is prohibited", concise)
    }
}
