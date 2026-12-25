package com.discordshield.app.engine

import com.discordshield.app.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

class GatewayVerifier(private val socksPort: Int = 1080) {
    data class VerifyResult(val success: Boolean, val latencyMs: Long, val detail: String)

    suspend fun verify(maxAttempts: Int = 2): VerifyResult {
        var lastDetail = "Discord Gateway unreachable (network filtered)"
        for (attempt in 1..maxAttempts) {
            val (latency, updaterOk) = coroutineScope {
                val gw = async(Dispatchers.IO) { measureGateway() }
                val upd = async(Dispatchers.IO) { verifyUpdater() }
                gw.await() to upd.await()
            }
            if (latency > 0 && updaterOk) {
                return VerifyResult(true, latency, "Gateway and Updater verified")
            }
            lastDetail = if (latency > 0) {
                "Discord Updater CDN unreachable (stable.dl2.discordapp.net)"
            } else {
                "Discord Gateway unreachable (network filtered)"
            }
            if (attempt < maxAttempts) delay(300L)
        }
        return VerifyResult(false, 0L, lastDetail)
    }

    suspend fun ping(): Long = withContext(Dispatchers.IO) { measureGateway() }

    private fun measureGateway(): Long {
        return try {
            val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort))
            val start = System.currentTimeMillis()
            val conn = URL(GATEWAY_URL).openConnection(proxy) as HttpURLConnection
            conn.connectTimeout = 3500
            conn.readTimeout = 4000
            conn.setRequestProperty("User-Agent", USER_AGENT)
            val code = conn.responseCode
            if (code !in 200..299) {
                conn.disconnect()
                return 0L
            }
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            conn.disconnect()
            val elapsed = (System.currentTimeMillis() - start).coerceAtLeast(1L)
            if (body.contains("gateway.discord.gg") || body.contains("\"url\"")) elapsed else 0L
        } catch (_: Exception) {
            0L
        }
    }

    private fun verifyUpdater(): Boolean {
        return try {
            val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort))
            val conn = URL(UPDATER_URL).openConnection(proxy) as HttpURLConnection
            conn.connectTimeout = 3500
            conn.readTimeout = 4000
            conn.setRequestProperty("User-Agent", USER_AGENT)
            val code = conn.responseCode
            conn.disconnect()
            code in 200..499 && code != 451
        } catch (_: Exception) {
            false
        }
    }

    companion object {
        private const val GATEWAY_URL = "https://discord.com/api/v9/gateway"
        private const val UPDATER_URL = "https://stable.dl2.discordapp.net/"
        private val USER_AGENT = "Mozilla/5.0 (Linux; Android 14) DiscordShield/${BuildConfig.VERSION_NAME}"
    }
}
