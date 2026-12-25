package com.discordshield.app.engine

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.Locale
import java.util.zip.CRC32
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object VoiceDecoyBuilder {
    private const val INITIAL_PACKET_SIZE = 1200
    private const val TAG_LENGTH = 16
    private const val PN_LENGTH = 4

    private val random = SecureRandom()
    private val quicV1InitialSalt = byteArrayOf(
        0x38, 0x76, 0x2c, 0xf7.toByte(), 0xf5.toByte(), 0x59, 0x34, 0xb3.toByte(),
        0x4d, 0x17, 0x9a.toByte(), 0xe6.toByte(), 0xa4.toByte(), 0xc8.toByte(),
        0x0c, 0xad.toByte(), 0xcc.toByte(), 0xbb.toByte(), 0x7f, 0x0a
    )

    private val iranSnis = listOf(
        "www.digikala.com", "www.aparat.com", "divar.ir",
        "snapp.ir", "torob.com", "www.arvancloud.ir"
    )
    private val cisSnis = listOf("yandex.ru", "vk.com", "ozon.ru", "mail.ru", "rutube.ru")
    private val globalSnis = listOf("www.google.com", "www.cloudflare.com", "cdn.jsdelivr.net")

    fun pickSniForRegion(regionCode: String?): String {
        val pool = when ((regionCode ?: "GL").trim().uppercase(Locale.US)) {
            "IR" -> iranSnis
            "RU", "BY" -> cisSnis
            else -> globalSnis
        }
        return pool[random.nextInt(pool.size)]
    }

    fun buildQuicInitial(sni: String): ByteArray {
        val safeSni = sni.trim().ifEmpty { "www.google.com" }
        val dcid = ByteArray(8).also(random::nextBytes)
        val scid = ByteArray(8).also(random::nextBytes)

        val initialSecret = hmacSha256(quicV1InitialSalt, dcid)
        val clientSecret = expandLabel(initialSecret, "client in", 32)
        val key = expandLabel(clientSecret, "quic key", 16)
        val iv = expandLabel(clientSecret, "quic iv", 12)
        val hp = expandLabel(clientSecret, "quic hp", 16)

        val cryptoFrame = buildCryptoFrame(buildClientHello(safeSni))
        val headerLength = 1 + 4 + 1 + 8 + 1 + 8 + 1 + 2 + PN_LENGTH
        val payloadLength = INITIAL_PACKET_SIZE - headerLength - TAG_LENGTH
        val payload = ByteArray(payloadLength)
        System.arraycopy(cryptoFrame, 0, payload, 0, cryptoFrame.size.coerceAtMost(payloadLength))

        val lengthField = PN_LENGTH + payloadLength + TAG_LENGTH
        val header = ByteArray(headerLength)
        var pos = 0
        header[pos++] = (0xC0 or (PN_LENGTH - 1)).toByte()
        header[pos++] = 0x00
        header[pos++] = 0x00
        header[pos++] = 0x00
        header[pos++] = 0x01
        header[pos++] = 8
        System.arraycopy(dcid, 0, header, pos, 8)
        pos += 8
        header[pos++] = 8
        System.arraycopy(scid, 0, header, pos, 8)
        pos += 8
        header[pos++] = 0
        header[pos++] = (0x40 or ((lengthField shr 8) and 0x3F)).toByte()
        header[pos++] = (lengthField and 0xFF).toByte()
        val pnOffset = pos
        repeat(PN_LENGTH) { header[pos++] = 0 }

        val nonce = iv.copyOf()
        for (i in 0 until PN_LENGTH) {
            nonce[nonce.size - PN_LENGTH + i] =
                (nonce[nonce.size - PN_LENGTH + i].toInt() xor header[pnOffset + i].toInt()).toByte()
        }

        val aead = Cipher.getInstance("AES/GCM/NoPadding")
        aead.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_LENGTH * 8, nonce))
        aead.updateAAD(header)
        val ciphertext = aead.doFinal(payload)

        val sample = ciphertext.copyOfRange(0, 16)
        val ecb = Cipher.getInstance("AES/ECB/NoPadding")
        ecb.init(Cipher.ENCRYPT_MODE, SecretKeySpec(hp, "AES"))
        val mask = ecb.doFinal(sample)

        header[0] = (header[0].toInt() xor (mask[0].toInt() and 0x0F)).toByte()
        for (i in 0 until PN_LENGTH) {
            header[pnOffset + i] = (header[pnOffset + i].toInt() xor mask[1 + i].toInt()).toByte()
        }

        val packet = ByteArray(INITIAL_PACKET_SIZE)
        System.arraycopy(header, 0, packet, 0, header.size)
        System.arraycopy(ciphertext, 0, packet, header.size, ciphertext.size)
        return packet
    }

    fun buildStunBindingRequest(): ByteArray {
        val txId = ByteArray(12).also(random::nextBytes)
        val attrs = ByteArrayOutputStream()

        fun writeAttr(type: Int, value: ByteArray) {
            attrs.write(u16(type))
            attrs.write(u16(value.size))
            attrs.write(value)
            repeat((4 - value.size % 4) % 4) { attrs.write(0) }
        }

        writeAttr(0x0006, "${randomToken(4)}:${randomToken(4)}".toByteArray(Charsets.US_ASCII))
        writeAttr(0x802A, ByteArray(8).also(random::nextBytes))
        writeAttr(0x0024, ByteBuffer.allocate(4).putInt(0x6E7F00FF - random.nextInt(0x100)).array())

        fun header(length: Int): ByteArray = ByteBuffer.allocate(20)
            .putShort(0x0001)
            .putShort(length.toShort())
            .putInt(0x2112A442)
            .put(txId)
            .array()

        val beforeIntegrity = attrs.toByteArray()
        val integrity = Mac.getInstance("HmacSHA1").run {
            init(SecretKeySpec(randomToken(22).toByteArray(Charsets.US_ASCII), "HmacSHA1"))
            doFinal(header(beforeIntegrity.size + 24) + beforeIntegrity)
        }
        writeAttr(0x0008, integrity)

        val beforeFp = attrs.toByteArray()
        val crc = CRC32().apply { update(header(beforeFp.size + 8) + beforeFp) }.value
        writeAttr(0x8028, ByteBuffer.allocate(4).putInt((crc xor 0x5354554EL).toInt()).array())

        val body = attrs.toByteArray()
        return header(body.size) + body
    }

    private fun buildCryptoFrame(data: ByteArray): ByteArray =
        byteArrayOf(0x06, 0x00) + encodeVarint(data.size.toLong()) + data

    private fun buildClientHello(sni: String): ByteArray {
        val exts = ByteArrayOutputStream()
        fun ext(type: Int, body: ByteArray) {
            exts.write(u16(type))
            exts.write(u16(body.size))
            exts.write(body)
        }
        val name = sni.toByteArray(Charsets.US_ASCII)
        ext(0x0000, u16(name.size + 3) + byteArrayOf(0) + u16(name.size) + name)
        ext(0x000A, u16(6) + u16(0x001D) + u16(0x0017) + u16(0x0018))
        val sigAlgs = intArrayOf(0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601)
        val sigOut = ByteArrayOutputStream()
        sigOut.write(u16(sigAlgs.size * 2))
        for (alg in sigAlgs) sigOut.write(u16(alg))
        ext(0x000D, sigOut.toByteArray())
        ext(0x0010, byteArrayOf(0x00, 0x03, 0x02, 'h'.code.toByte(), '3'.code.toByte()))
        ext(0x002B, byteArrayOf(0x02, 0x03, 0x04))
        ext(0x002D, byteArrayOf(0x01, 0x01))
        ext(0x0033, u16(36) + u16(0x001D) + u16(32) + ByteArray(32).also(random::nextBytes))
        ext(0x0039, buildTransportParams())

        val extBytes = exts.toByteArray()
        val body = ByteArrayOutputStream()
        body.write(u16(0x0303))
        body.write(ByteArray(32).also(random::nextBytes))
        body.write(0)
        body.write(u16(6))
        body.write(u16(0x1301))
        body.write(u16(0x1302))
        body.write(u16(0x1303))
        body.write(1)
        body.write(0)
        body.write(u16(extBytes.size))
        body.write(extBytes)

        val bodyBytes = body.toByteArray()
        return byteArrayOf(
            0x01,
            ((bodyBytes.size shr 16) and 0xFF).toByte(),
            ((bodyBytes.size shr 8) and 0xFF).toByte(),
            (bodyBytes.size and 0xFF).toByte()
        ) + bodyBytes
    }

    private fun buildTransportParams(): ByteArray {
        val out = ByteArrayOutputStream()
        fun param(id: Long, value: Long) {
            val valBytes = encodeVarint(value)
            out.write(encodeVarint(id))
            out.write(encodeVarint(valBytes.size.toLong()))
            out.write(valBytes)
        }
        param(0x01, 30_000)
        param(0x03, 1472)
        param(0x04, 15_728_640)
        param(0x05, 6_291_456)
        param(0x06, 6_291_456)
        param(0x07, 6_291_456)
        param(0x08, 100)
        param(0x09, 103)
        out.write(0x0F)
        out.write(0x00)
        return out.toByteArray()
    }

    private fun expandLabel(secret: ByteArray, label: String, length: Int): ByteArray {
        val fullLabel = "tls13 $label".toByteArray(Charsets.US_ASCII)
        val info = ByteBuffer.allocate(5 + fullLabel.size)
            .putShort(length.toShort())
            .put(fullLabel.size.toByte())
            .put(fullLabel)
            .put(0)
            .put(1)
            .array()
        return hmacSha256(secret, info).copyOf(length)
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(data)
        }

    private fun encodeVarint(v: Long): ByteArray = when {
        v < 0x40 -> byteArrayOf(v.toByte())
        v < 0x4000 -> byteArrayOf((0x40 or ((v shr 8).toInt() and 0x3F)).toByte(), (v and 0xFF).toByte())
        v < 0x40000000 -> byteArrayOf(
            (0x80 or ((v shr 24).toInt() and 0x3F)).toByte(),
            ((v shr 16) and 0xFF).toByte(),
            ((v shr 8) and 0xFF).toByte(),
            (v and 0xFF).toByte()
        )
        else -> ByteArray(8) { i ->
            val raw = ((v ushr (8 * (7 - i))) and 0xFF).toInt()
            (if (i == 0) raw or 0xC0 else raw).toByte()
        }
    }

    private fun randomToken(length: Int): String {
        val alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
        return buildString(length) {
            repeat(length) { append(alphabet[random.nextInt(alphabet.length)]) }
        }
    }

    private fun u16(v: Int) = byteArrayOf(((v shr 8) and 0xFF).toByte(), (v and 0xFF).toByte())
}
