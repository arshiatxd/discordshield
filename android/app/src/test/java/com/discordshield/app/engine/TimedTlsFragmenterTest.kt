package com.discordshield.app.engine

import com.discordshield.app.model.TlsFragmentMode
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class TimedTlsFragmenterTest {
    private fun buildSampleClientHello(sni: String): Pair<ByteArray, ByteArray> {
        val sniBytes = sni.toByteArray(Charsets.US_ASCII)
        val extBody = ByteArrayOutputStream().apply {
            val listLen = sniBytes.size + 3
            write((listLen shr 8) and 0xFF); write(listLen and 0xFF)
            write(0)
            write((sniBytes.size shr 8) and 0xFF); write(sniBytes.size and 0xFF)
            write(sniBytes)
        }.toByteArray()
        val exts = ByteArrayOutputStream().apply {
            write(0x00); write(0x00)
            write((extBody.size shr 8) and 0xFF); write(extBody.size and 0xFF)
            write(extBody)
            write(0x00); write(0x17); write(0x00); write(0x00)
            write(0x00); write(0x2B); write(0x00); write(0x03); write(0x02); write(0x03); write(0x04)
        }.toByteArray()
        val hsBody = ByteArrayOutputStream().apply {
            write(0x03); write(0x03)
            write(ByteArray(32) { 0x42 })
            write(0)
            write(0x00); write(0x02); write(0x13); write(0x01)
            write(0x01); write(0x00)
            write((exts.size shr 8) and 0xFF); write(exts.size and 0xFF)
            write(exts)
        }.toByteArray()
        val hs = ByteArrayOutputStream().apply {
            write(0x01)
            write((hsBody.size shr 16) and 0xFF)
            write((hsBody.size shr 8) and 0xFF)
            write(hsBody.size and 0xFF)
            write(hsBody)
        }.toByteArray()
        val record = ByteArrayOutputStream().apply {
            write(0x16); write(0x03); write(0x01)
            write((hs.size shr 8) and 0xFF); write(hs.size and 0xFF)
            write(hs)
        }.toByteArray()
        return record to hs
    }

    @Test
    fun findSniOffsetMatchesHostname() {
        val (_, hs) = buildSampleClientHello("discord.com")
        val offset = TimedTlsFragmenter.findSniOffset(hs)
        assertTrue(offset > 0)
        assertEquals("discord.com", String(hs, offset, "discord.com".length, Charsets.US_ASCII))
    }

    @Test
    fun sniTimedAndMicroTimedRecordsReassembleByteForByte() {
        val (record, hs) = buildSampleClientHello("gateway.discord.gg")

        for (mode in listOf(TlsFragmentMode.SNI_TIMED, TlsFragmentMode.MICRO_TIMED)) {
            val fragments = TimedTlsFragmenter.buildTlsFragments(record, mode)
            assertTrue(fragments.size >= 3)
            if (mode == TlsFragmentMode.MICRO_TIMED) {
                assertTrue(fragments.size >= 10)
            }
            val reassembled = ByteArrayOutputStream()
            for (frag in fragments) {
                assertEquals(0x16, frag[0].toInt() and 0xFF)
                assertEquals(0x03, frag[1].toInt() and 0xFF)
                assertEquals(0x01, frag[2].toInt() and 0xFF)
                val len = ((frag[3].toInt() and 0xFF) shl 8) or (frag[4].toInt() and 0xFF)
                assertEquals(frag.size - 5, len)
                reassembled.write(frag, 5, len)
            }
            assertArrayEquals(hs, reassembled.toByteArray())
        }
    }

    @Test
    fun splitsHttpHostHeaderAndPassesNonTlsThrough() {
        val http = "GET /api/v9/gateway HTTP/1.1\r\nHost: discord.com\r\n\r\n".toByteArray(Charsets.US_ASCII)
        val parts = TimedTlsFragmenter.buildTlsFragments(http, TlsFragmentMode.SNI_TIMED)
        assertEquals(3, parts.size)
        val merged = ByteArrayOutputStream().apply { parts.forEach { write(it) } }.toByteArray()
        assertArrayEquals(http, merged)

        val raw = byteArrayOf(0x01, 0x02, 0x03, 0x04)
        val untouched = TimedTlsFragmenter.buildTlsFragments(raw, TlsFragmentMode.MICRO_TIMED)
        assertEquals(1, untouched.size)
        assertArrayEquals(raw, untouched[0])
    }
}
