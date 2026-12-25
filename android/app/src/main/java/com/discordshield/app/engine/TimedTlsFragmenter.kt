package com.discordshield.app.engine

import com.discordshield.app.model.TlsFragmentMode
import java.io.OutputStream
import java.security.SecureRandom

object TimedTlsFragmenter {
    private val random = SecureRandom()

    fun findSniOffset(handshakePayload: ByteArray): Int {
        if (handshakePayload.size < 43 || (handshakePayload[0].toInt() and 0xFF) != 0x01) {
            return -1
        }
        var pos = 4 + 2 + 32
        if (pos >= handshakePayload.size) return -1
        val sessionIdLen = handshakePayload[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen

        if (pos + 2 > handshakePayload.size) return -1
        val cipherSuitesLen = u16(handshakePayload, pos)
        pos += 2 + cipherSuitesLen

        if (pos + 1 > handshakePayload.size) return -1
        val compressionLen = handshakePayload[pos].toInt() and 0xFF
        pos += 1 + compressionLen

        if (pos + 2 > handshakePayload.size) return -1
        val extensionsLen = u16(handshakePayload, pos)
        pos += 2
        val extEnd = (pos + extensionsLen).coerceAtMost(handshakePayload.size)

        while (pos + 4 <= extEnd) {
            val extType = u16(handshakePayload, pos)
            val extLen = u16(handshakePayload, pos + 2)
            pos += 4
            if (pos + extLen > extEnd) return -1
            if (extType == 0x0000 && extLen >= 5) {
                val listLen = u16(handshakePayload, pos)
                var entryPos = pos + 2
                val listEnd = (entryPos + listLen).coerceAtMost(pos + extLen)
                while (entryPos + 3 <= listEnd) {
                    val nameType = handshakePayload[entryPos].toInt() and 0xFF
                    val nameLen = u16(handshakePayload, entryPos + 1)
                    entryPos += 3
                    if (entryPos + nameLen > listEnd) return -1
                    if (nameType == 0 && nameLen > 0) return entryPos
                    entryPos += nameLen
                }
                return -1
            }
            pos += extLen
        }
        return -1
    }

    fun buildTlsFragments(data: ByteArray, mode: TlsFragmentMode): List<ByteArray> {
        if (data.isEmpty() || mode == TlsFragmentMode.NONE) {
            return if (data.isEmpty()) emptyList() else listOf(data)
        }
        if (data.size < 6 || (data[0].toInt() and 0xFF) != 0x16 || (data[1].toInt() and 0xFF) != 0x03) {
            return buildHttpFragments(data)
        }

        val recordLen = u16(data, 3)
        if (recordLen < 4 || data.size < 5 + recordLen) {
            return listOf(data)
        }

        val major = data[1]
        val minor = data[2]
        val payload = data.copyOfRange(5, 5 + recordLen)
        val trailing = if (data.size > 5 + recordLen) data.copyOfRange(5 + recordLen, data.size) else null
        val result = ArrayList<ByteArray>()

        if (mode == TlsFragmentMode.SNI_TIMED) {
            val sniOffset = findSniOffset(payload)
            val primaryCut = (if (sniOffset >= 0) sniOffset + 2 else recordLen / 2).coerceIn(2, recordLen - 2)
            val c1 = (primaryCut / 2).coerceIn(1, primaryCut - 1)
            val c2 = primaryCut
            val c3 = (primaryCut + 4).coerceIn(c2 + 1, recordLen)

            result.add(wrapRecord(major, minor, payload, 0, c1, null))
            result.add(wrapRecord(major, minor, payload, c1, c2 - c1, null))
            if (c3 < recordLen) {
                result.add(wrapRecord(major, minor, payload, c2, c3 - c2, null))
                result.add(wrapRecord(major, minor, payload, c3, recordLen - c3, trailing))
            } else {
                result.add(wrapRecord(major, minor, payload, c2, recordLen - c2, trailing))
            }
            return result
        }

        val microLimit = recordLen.coerceAtMost(256)
        var offset = 0
        val maxMicroRecords = 31

        while (offset < microLimit && result.size < maxMicroRecords) {
            val remainingMicro = microLimit - offset
            var chunk = 3 + random.nextInt(5)
            val recordsLeft = maxMicroRecords - result.size
            val minForCap = (remainingMicro + recordsLeft - 1) / recordsLeft
            if (chunk < minForCap) chunk = minForCap
            if (chunk > remainingMicro) chunk = remainingMicro

            val isFinal = (offset + chunk) >= recordLen
            result.add(wrapRecord(major, minor, payload, offset, chunk, if (isFinal) trailing else null))
            offset += chunk
        }

        if (offset < recordLen) {
            result.add(wrapRecord(major, minor, payload, offset, recordLen - offset, trailing))
        }
        return result
    }

    fun writeInitialPayload(out: OutputStream, data: ByteArray, mode: TlsFragmentMode) {
        val fragments = buildTlsFragments(data, mode)
        if (fragments.isEmpty()) return
        val minDelay = if (mode == TlsFragmentMode.MICRO_TIMED) 5L else 4L
        val span = if (mode == TlsFragmentMode.MICRO_TIMED) 6 else 5
        for (i in fragments.indices) {
            out.write(fragments[i])
            out.flush()
            if (i + 1 < fragments.size) {
                val delayMs = minDelay + random.nextInt(span)
                try {
                    Thread.sleep(delayMs)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return
                }
            }
        }
    }

    private fun buildHttpFragments(data: ByteArray): List<ByteArray> {
        if (data.size < 12) return listOf(data)
        val prefix = String(data, 0, 4, Charsets.US_ASCII)
        val isHttp = prefix == "GET " || prefix == "POST" || prefix == "HEAD" ||
            prefix == "PUT " || prefix == "OPTI" || prefix == "CONN" ||
            prefix == "DELE" || prefix == "PATC"
        if (!isHttp) return listOf(data)

        val text = String(data, Charsets.US_ASCII)
        val hostIdx = text.indexOf("\r\nHost:", ignoreCase = true)
        val cut1: Int
        val cut2: Int
        if (hostIdx >= 0 && hostIdx + 10 < data.size) {
            cut1 = hostIdx + 6
            cut2 = (hostIdx + 10).coerceAtMost(data.size - 1)
        } else {
            cut1 = 16.coerceAtMost(data.size - 2)
            cut2 = (cut1 + 4).coerceAtMost(data.size - 1)
        }
        if (cut1 <= 0 || cut2 <= cut1 || cut2 >= data.size) return listOf(data)
        return listOf(
            data.copyOfRange(0, cut1),
            data.copyOfRange(cut1, cut2),
            data.copyOfRange(cut2, data.size)
        )
    }

    private fun wrapRecord(
        major: Byte,
        minor: Byte,
        payload: ByteArray,
        offset: Int,
        length: Int,
        trailing: ByteArray?
    ): ByteArray {
        val extra = trailing?.size ?: 0
        val out = ByteArray(5 + length + extra)
        out[0] = 0x16
        out[1] = major
        out[2] = minor
        out[3] = ((length shr 8) and 0xFF).toByte()
        out[4] = (length and 0xFF).toByte()
        System.arraycopy(payload, offset, out, 5, length)
        if (trailing != null && extra > 0) {
            System.arraycopy(trailing, 0, out, 5 + length, extra)
        }
        return out
    }

    private fun u16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
}
