package com.discordshield.app.engine

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

class SocksRelayServerTest {
    @Test
    fun extractsTlsSniFromClientHello() {
        val discordHello = buildClientHello("discord.com")
        assertEquals("discord.com", SocksRelayServer.extractTlsSni(discordHello, discordHello.size))

        val googleHello = buildClientHello("www.google.com")
        assertEquals("www.google.com", SocksRelayServer.extractTlsSni(googleHello, googleHello.size))

        val notTls = "GET / HTTP/1.1\r\nHost: discord.com\r\n\r\n".toByteArray(Charsets.US_ASCII)
        assertNull(SocksRelayServer.extractTlsSni(notTls, notTls.size))
    }

    @Test
    fun extractsHttpHostHeader() {
        val req = "GET /api/v9/gateway HTTP/1.1\r\nHost: discord.com:80\r\nUser-Agent: test\r\n\r\n"
            .toByteArray(Charsets.US_ASCII)
        assertEquals("discord.com", SocksRelayServer.extractHttpHost(req, req.size))
        assertNull(SocksRelayServer.extractHttpHost(byteArrayOf(0x16, 0x03, 0x01), 3))
    }

    @Test
    fun routesOnlyDiscordToByeDpi() {
        assertTrue(SocksRelayServer.shouldUseByeDpi("discord.com", null))
        assertTrue(SocksRelayServer.shouldUseByeDpi("gateway.discord.gg", null))
        assertTrue(SocksRelayServer.shouldUseByeDpi("rotterdam12.discord.media", null))
        assertFalse(SocksRelayServer.shouldUseByeDpi("www.google.com", null))
        assertFalse(SocksRelayServer.shouldUseByeDpi("example.com", null))

        assertTrue(SocksRelayServer.shouldUseByeDpi(null, InetAddress.getByName("162.159.135.232")))
        assertFalse(SocksRelayServer.shouldUseByeDpi(null, InetAddress.getByName("142.250.185.78")))
        assertFalse(SocksRelayServer.shouldUseByeDpi("www.google.com", InetAddress.getByName("162.159.135.232")))
    }

    @Test
    fun liveLoopbackRoutesDirectAndByeDpiCorrectly() {
        val running = AtomicBoolean(true)
        val directEchoHits = AtomicInteger(0)
        val mockBackendHits = AtomicInteger(0)
        val mockDohHits = AtomicInteger(0)
        val dohIps = setOf("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4")

        val directServer = ServerSocket()
        directServer.reuseAddress = true
        directServer.bind(InetSocketAddress("127.0.0.1", 443))

        val directThread = thread(isDaemon = true) {
            while (running.get()) {
                val s = try { directServer.accept() } catch (_: Exception) { break }
                thread(isDaemon = true) {
                    s.use {
                        directEchoHits.incrementAndGet()
                        val buf = ByteArray(4096)
                        val n = it.getInputStream().read(buf)
                        if (n > 0) {
                            it.getOutputStream().write(buf, 0, n)
                            it.getOutputStream().flush()
                        }
                    }
                }
            }
        }

        val mockBackend = ServerSocket()
        mockBackend.reuseAddress = true
        mockBackend.bind(InetSocketAddress("127.0.0.1", 0))
        val mockBackendPort = mockBackend.localPort

        val backendThread = thread(isDaemon = true) {
            while (running.get()) {
                val s = try { mockBackend.accept() } catch (_: Exception) { break }
                thread(isDaemon = true) {
                    s.use {
                        val input = DataInputStream(it.getInputStream())
                        val out = it.getOutputStream()
                        val ver = input.readUnsignedByte()
                        val nMethods = input.readUnsignedByte()
                        input.readFully(ByteArray(nMethods))
                        if (ver != 0x05) return@use
                        out.write(byteArrayOf(0x05, 0x00))
                        out.flush()
                        input.readUnsignedByte()
                        input.readUnsignedByte()
                        input.readUnsignedByte()
                        val atyp = input.readUnsignedByte()
                        val dstHost = when (atyp) {
                            0x01 -> {
                                val b = ByteArray(4)
                                input.readFully(b)
                                InetAddress.getByAddress(b).hostAddress ?: ""
                            }
                            0x04 -> {
                                val b = ByteArray(16)
                                input.readFully(b)
                                InetAddress.getByAddress(b).hostAddress ?: ""
                            }
                            0x03 -> {
                                val len = input.readUnsignedByte()
                                val b = ByteArray(len)
                                input.readFully(b)
                                String(b, Charsets.US_ASCII)
                            }
                            else -> return@use
                        }
                        input.readFully(ByteArray(2))
                        if (dstHost in dohIps) {
                            mockDohHits.incrementAndGet()
                            out.write(byteArrayOf(0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                            out.flush()
                            return@use
                        }
                        mockBackendHits.incrementAndGet()
                        out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                        out.flush()
                        val buf = ByteArray(4096)
                        val n = input.read(buf)
                        if (n > 0) {
                            out.write(buf, 0, n)
                            out.flush()
                        }
                    }
                }
            }
        }

        val relayPort = SocksRelayServer.reserveFreeLoopbackPort()
        val relay = SocksRelayServer(
            dnsService = CleanDnsService(),
            listenPort = relayPort,
            quicDecoy = ByteArray(1200),
            stunDecoy = ByteArray(100),
            dtlsDecoy = ByteArray(226)
        )
        relay.setBackendPort(mockBackendPort)
        relay.start()

        try {
            val (dotRep, dotSock) = socksConnect(relayPort, byteArrayOf(198.toByte(), 18, 0, 2), null, 853)
            dotSock.close()
            assertEquals(0x05, dotRep)

            val googleHello = buildClientHello("www.google.com")
            socksConnect(relayPort, byteArrayOf(127, 0, 0, 1), null, 443).let { (rep, sock) ->
                assertEquals(0x00, rep)
                sock.use {
                    it.soTimeout = 4000
                    it.getOutputStream().write(googleHello)
                    it.getOutputStream().flush()
                    val echoed = readExact(DataInputStream(it.getInputStream()), googleHello.size)
                    assertArrayEquals(googleHello, echoed)
                }
            }
            assertEquals(1, directEchoHits.get())
            assertEquals(0, mockBackendHits.get())
            assertEquals(1L, relay.directCount())
            assertEquals(0L, relay.proxiedCount())

            val discordHello = buildClientHello("discord.com")
            socksConnect(relayPort, byteArrayOf(127, 0, 0, 1), null, 443).let { (rep, sock) ->
                assertEquals(0x00, rep)
                sock.use {
                    it.soTimeout = 4000
                    it.getOutputStream().write(discordHello)
                    it.getOutputStream().flush()
                    val echoed = readExact(DataInputStream(it.getInputStream()), discordHello.size)
                    assertArrayEquals(discordHello, echoed)
                }
            }
            assertEquals(1, directEchoHits.get())
            assertEquals(1, mockBackendHits.get())
            assertEquals(1L, relay.proxiedCount())

            val domainPayload = "ping-domain".toByteArray(Charsets.US_ASCII)
            socksConnect(relayPort, null, "discord.com", 443).let { (rep, sock) ->
                assertEquals(0x00, rep)
                sock.use {
                    it.soTimeout = 4000
                    it.getOutputStream().write(domainPayload)
                    it.getOutputStream().flush()
                    val echoed = readExact(DataInputStream(it.getInputStream()), domainPayload.size)
                    assertArrayEquals(domainPayload, echoed)
                }
            }
            assertEquals(2, mockBackendHits.get())
            assertEquals(2L, relay.proxiedCount())
            assertTrue("Expected concurrent DoH race hits through backend", mockDohHits.get() >= 1)
        } finally {
            running.set(false)
            relay.stop()
            try { directServer.close() } catch (_: Exception) {}
            try { mockBackend.close() } catch (_: Exception) {}
            directThread.join(500)
            backendThread.join(500)
        }
    }

    private fun socksConnect(
        relayPort: Int,
        ipv4: ByteArray?,
        domain: String?,
        dstPort: Int
    ): Pair<Int, Socket> {
        val socket = Socket()
        socket.connect(InetSocketAddress("127.0.0.1", relayPort), 3000)
        socket.soTimeout = 5000
        val out = socket.getOutputStream()
        val input = DataInputStream(socket.getInputStream())
        out.write(byteArrayOf(0x05, 0x01, 0x00))
        out.flush()
        assertEquals(0x05, input.readUnsignedByte())
        assertEquals(0x00, input.readUnsignedByte())

        val req = ByteArrayOutputStream()
        req.write(byteArrayOf(0x05, 0x01, 0x00))
        if (domain != null) {
            val hostBytes = domain.toByteArray(Charsets.US_ASCII)
            req.write(0x03)
            req.write(hostBytes.size)
            req.write(hostBytes)
        } else {
            req.write(0x01)
            req.write(ipv4!!)
        }
        req.write((dstPort shr 8) and 0xFF)
        req.write(dstPort and 0xFF)
        out.write(req.toByteArray())
        out.flush()

        assertEquals(0x05, input.readUnsignedByte())
        val rep = input.readUnsignedByte()
        input.readUnsignedByte()
        val atyp = input.readUnsignedByte()
        val skip = when (atyp) {
            0x01 -> 4
            0x04 -> 16
            0x03 -> input.readUnsignedByte()
            else -> 0
        }
        input.readFully(ByteArray(skip + 2))
        return rep to socket
    }

    private fun readExact(input: DataInputStream, count: Int): ByteArray {
        val buf = ByteArray(count)
        input.readFully(buf)
        return buf
    }

    private fun buildClientHello(hostname: String): ByteArray {
        val hostBytes = hostname.toByteArray(Charsets.US_ASCII)
        val sniEntryLen = 1 + 2 + hostBytes.size
        val sniExtLen = 2 + sniEntryLen
        val extensionsLen = 4 + sniExtLen

        val body = ByteArrayOutputStream()
        body.write(byteArrayOf(0x03, 0x03))
        body.write(ByteArray(32))
        body.write(0x00)
        body.write(byteArrayOf(0x00, 0x02, 0x13, 0x01))
        body.write(byteArrayOf(0x01, 0x00))
        body.write((extensionsLen shr 8) and 0xFF)
        body.write(extensionsLen and 0xFF)
        body.write(byteArrayOf(0x00, 0x00))
        body.write((sniExtLen shr 8) and 0xFF)
        body.write(sniExtLen and 0xFF)
        body.write((sniEntryLen shr 8) and 0xFF)
        body.write(sniEntryLen and 0xFF)
        body.write(0x00)
        body.write((hostBytes.size shr 8) and 0xFF)
        body.write(hostBytes.size and 0xFF)
        body.write(hostBytes)

        val bodyBytes = body.toByteArray()
        val hsLen = bodyBytes.size
        val recLen = 4 + hsLen

        val out = ByteArrayOutputStream()
        out.write(0x16)
        out.write(byteArrayOf(0x03, 0x01))
        out.write((recLen shr 8) and 0xFF)
        out.write(recLen and 0xFF)
        out.write(0x01)
        out.write((hsLen shr 16) and 0xFF)
        out.write((hsLen shr 8) and 0xFF)
        out.write(hsLen and 0xFF)
        out.write(bodyBytes)
        return out.toByteArray()
    }
}
