package com.discordshield.app.engine

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit

class XrayRunner {
    @Volatile
    private var process: Process? = null

    @Volatile
    private var configFile: File? = null

    @Volatile
    var lastError: String = ""
        private set

    fun isRunning(): Boolean = process?.isAlive == true

    suspend fun start(
        nativeLibDir: String,
        cacheDir: File,
        parsed: ParsedCustomProxy,
        localPort: Int
    ): Result<Unit> = withContext(Dispatchers.IO) {
        stop()
        lastError = ""

        val summary = buildConfigSummary(parsed, localPort)
        DiagnosticTracker.beginXrayRun(summary)

        val bin = File(nativeLibDir, "libxray.so")
        if (!bin.exists()) {
            val msg = "V2Ray core requires a supported native binary; use SOCKS5/HTTP proxy if unavailable."
            lastError = msg
            DiagnosticTracker.appendXrayLine(msg)
            return@withContext Result.failure(IllegalStateException(msg))
        }

        val cfg = try {
            ProxyUriParser.buildXrayConfig(parsed, localPort)
        } catch (e: Exception) {
            val msg = e.message ?: "Invalid Xray configuration."
            lastError = msg
            DiagnosticTracker.appendXrayLine(msg)
            return@withContext Result.failure(IllegalArgumentException(msg, e))
        }

        val tempCfg = File(cacheDir, "xray_$localPort.json")
        try {
            tempCfg.writeText(cfg, Charsets.UTF_8)
            configFile = tempCfg

            val proc = ProcessBuilder(bin.absolutePath, "run", "-c", tempCfg.absolutePath)
                .directory(cacheDir)
                .redirectErrorStream(true)
                .start()
            process = proc

            val readerThread = Thread({
                try {
                    proc.inputStream.bufferedReader().useLines { lines ->
                        for (line in lines) {
                            val trimmed = line.trim()
                            if (trimmed.isEmpty()) continue
                            DiagnosticTracker.appendXrayLine(trimmed)
                            if (trimmed.contains("error", ignoreCase = true) ||
                                trimmed.contains("failed", ignoreCase = true) ||
                                trimmed.contains("panic", ignoreCase = true)
                            ) {
                                lastError = formatConciseError(trimmed)
                            }
                        }
                    }
                } catch (_: Exception) {
                }
            }, "DiscordShield-XrayLog").apply {
                isDaemon = true
                start()
            }

            val deadline = System.currentTimeMillis() + 3500L
            while (System.currentTimeMillis() < deadline) {
                if (!proc.isAlive) {
                    readerThread.join(250L)
                    val exitCode = runCatching { proc.exitValue() }.getOrDefault(-1)
                    DiagnosticTracker.setXrayExit(exitCode)
                    val msg = lastError.ifBlank { "Xray exited with code $exitCode" }
                    stop()
                    return@withContext Result.failure(IllegalStateException(msg))
                }
                val ready = try {
                    Socket().use { s ->
                        s.connect(InetSocketAddress("127.0.0.1", localPort), 150)
                        true
                    }
                } catch (_: Exception) {
                    false
                }
                if (ready) {
                    DiagnosticTracker.recordEvent("XRAY", "ready port=$localPort")
                    return@withContext Result.success(Unit)
                }
                delay(50L)
            }

            if (!proc.isAlive) {
                readerThread.join(250L)
                val exitCode = runCatching { proc.exitValue() }.getOrDefault(-1)
                DiagnosticTracker.setXrayExit(exitCode)
                val msg = lastError.ifBlank { "Xray failed to start (code $exitCode)." }
                stop()
                return@withContext Result.failure(IllegalStateException(msg))
            }
            Result.success(Unit)
        } catch (e: Exception) {
            val msg = formatConciseError(e.message ?: "Failed to launch Xray core.")
            lastError = msg
            DiagnosticTracker.appendXrayLine(msg)
            stop()
            Result.failure(IllegalStateException(msg, e))
        }
    }

    fun stop() {
        val proc = process
        process = null
        if (proc != null) {
            try { proc.destroy() } catch (_: Exception) {}
            try {
                if (!proc.waitFor(400L, TimeUnit.MILLISECONDS)) {
                    proc.destroyForcibly()
                }
            } catch (_: Exception) {
            }
        }
        val cfg = configFile
        configFile = null
        try {
            if (cfg != null && cfg.exists()) cfg.delete()
        } catch (_: Exception) {
        }
    }

    companion object {
        fun formatConciseError(rawLine: String): String {
            var cleaned = DiagnosticTracker.sanitize(rawLine).trim()
            if (cleaned.contains(" > ")) {
                cleaned = cleaned.substringAfterLast(" > ").trim()
            }
            cleaned = cleaned
                .removePrefix("infra/conf:")
                .removePrefix("main:")
                .removePrefix("Failed to start:")
                .trim()
            return if (cleaned.length > 220) cleaned.take(220).trimEnd() + "\u2026" else cleaned
        }

        private fun buildConfigSummary(parsed: ParsedCustomProxy, localPort: Int): String {
            val hostKind = when {
                parsed.host.isBlank() -> "json"
                parsed.host.contains(':') -> "ipv6"
                parsed.host.all { it.isDigit() || it == '.' } -> "ipv4"
                else -> "domain"
            }
            return "proto=${parsed.protocolLabel} host=$hostKind:${parsed.port} local=$localPort"
        }

        suspend fun testCustomProxy(context: Context, uri: String): Pair<Boolean, String> {
            val parsed = ProxyUriParser.parse(uri).getOrElse {
                val msg = it.message ?: "Invalid proxy URI"
                DiagnosticTracker.setCustomProxyTest("parse failed: $msg")
                return false to msg
            }

            val xrayRunner = XrayRunner()
            val relayPort = SocksRelayServer.reserveFreeLoopbackPort()
            val relay = SocksRelayServer(
                dnsService = CleanDnsService(),
                listenPort = relayPort,
                quicDecoy = ByteArray(0),
                stunDecoy = ByteArray(0),
                dtlsDecoy = ByteArray(0)
            )
            return try {
                when (parsed.kind) {
                    ProxyTransportKind.XRAY -> {
                        val xrayPort = SocksRelayServer.reserveFreeLoopbackPort()
                        val startRes = xrayRunner.start(
                            context.applicationInfo.nativeLibraryDir,
                            context.cacheDir,
                            parsed,
                            xrayPort
                        )
                        if (startRes.isFailure) {
                            val msg = startRes.exceptionOrNull()?.message ?: "Xray failed to start"
                            DiagnosticTracker.setCustomProxyTest("${parsed.protocolLabel} -> start failed: $msg")
                            return false to msg
                        }
                        relay.setUpstream(
                            SocksRelayServer.UpstreamConfig(
                                mode = SocksRelayServer.UpstreamMode.SOCKS5,
                                host = "127.0.0.1",
                                port = xrayPort
                            )
                        )
                    }
                    ProxyTransportKind.SOCKS5 -> {
                        relay.setUpstream(
                            SocksRelayServer.UpstreamConfig(
                                mode = SocksRelayServer.UpstreamMode.SOCKS5,
                                host = parsed.host,
                                port = parsed.port,
                                username = parsed.username,
                                password = parsed.password
                            )
                        )
                    }
                    ProxyTransportKind.HTTP -> {
                        relay.setUpstream(
                            SocksRelayServer.UpstreamConfig(
                                mode = SocksRelayServer.UpstreamMode.HTTP,
                                host = parsed.host,
                                port = parsed.port,
                                username = parsed.username,
                                password = parsed.password
                            )
                        )
                    }
                }
                relay.start()
                val verifier = GatewayVerifier(relayPort)
                val result = verifier.verify(1)
                if (result.success) {
                    val okMsg = "Verified \u2022 ${result.latencyMs} ms (${parsed.protocolLabel})"
                    DiagnosticTracker.setCustomProxyTest("${parsed.protocolLabel} -> $okMsg")
                    true to okMsg
                } else {
                    val failMsg = "${parsed.protocolLabel} failed: ${result.detail}"
                    DiagnosticTracker.setCustomProxyTest(failMsg)
                    false to failMsg
                }
            } catch (e: Exception) {
                val errMsg = e.message ?: "Test failed"
                DiagnosticTracker.setCustomProxyTest("${parsed.protocolLabel} -> error: $errMsg")
                false to errMsg
            } finally {
                relay.stop()
                xrayRunner.stop()
            }
        }
    }
}
