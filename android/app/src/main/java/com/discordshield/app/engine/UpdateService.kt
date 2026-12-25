package com.discordshield.app.engine

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

data class UpdateInfo(
    val version: String,
    val tag: String,
    val downloadUrl: String,
    val size: Long,
    val notes: String
)

class UpdateService(private val currentVersion: String) {
    suspend fun checkForUpdate(): UpdateInfo? = withContext(Dispatchers.IO) {
        try {
            val conn = URL(LATEST_RELEASE_URL).openConnection() as HttpURLConnection
            conn.connectTimeout = 4500
            conn.readTimeout = 6000
            conn.useCaches = false
            conn.setRequestProperty("Accept", "application/vnd.github+json")
            conn.setRequestProperty("X-GitHub-Api-Version", "2022-11-28")
            conn.setRequestProperty("User-Agent", "DiscordShield-Android/$currentVersion")
            if (conn.responseCode !in 200..299) {
                conn.disconnect()
                return@withContext null
            }
            val json = conn.inputStream.bufferedReader().use { it.readText() }
            conn.disconnect()
            parseRelease(json, currentVersion)
        } catch (_: Exception) {
            null
        }
    }

    suspend fun downloadApk(
        context: Context,
        info: UpdateInfo,
        onProgress: (Float) -> Unit
    ): File = withContext(Dispatchers.IO) {
        val dir = File(context.cacheDir, UPDATE_DIR).apply { mkdirs() }
        cleanupStaleDownloads(context, minAgeMs = 0L)
        val safeTag = info.tag.filter { it.isLetterOrDigit() || it == '.' || it == '-' }
        val target = File(dir, "DiscordShield-$safeTag.apk")
        val partial = File(dir, "DiscordShield-$safeTag.apk.part")

        try {
            val conn = URL(info.downloadUrl).openConnection() as HttpURLConnection
            conn.connectTimeout = 10000
            conn.readTimeout = 30000
            conn.instanceFollowRedirects = true
            conn.setRequestProperty("User-Agent", "DiscordShield-Android/$currentVersion")
            if (conn.responseCode !in 200..299) {
                throw IOException("HTTP ${conn.responseCode}")
            }

            val total = if (conn.contentLengthLong > 0) conn.contentLengthLong else info.size
            var received = 0L
            conn.inputStream.use { input ->
                FileOutputStream(partial).use { output ->
                    val buffer = ByteArray(65536)
                    while (true) {
                        val read = input.read(buffer)
                        if (read <= 0) break
                        output.write(buffer, 0, read)
                        received += read
                        if (total > 0) {
                            onProgress((received.toFloat() / total.toFloat()).coerceIn(0f, 1f))
                        }
                    }
                }
            }
            conn.disconnect()

            if (info.size > 0 && received != info.size) {
                throw IOException("Downloaded APK size mismatch.")
            }
            if (!hasZipHeader(partial)) {
                throw IOException("Downloaded file is not a valid APK archive.")
            }
            if (target.exists()) target.delete()
            if (!partial.renameTo(target)) {
                partial.copyTo(target, overwrite = true)
                partial.delete()
            }
            onProgress(1f)
            target
        } catch (e: Exception) {
            partial.delete()
            throw e
        }
    }

    companion object {
        const val UPDATE_DIR = "DiscordShieldUpdate"
        private const val LATEST_RELEASE_URL = "https://api.github.com/repos/arshiatxd/discordshield/releases/latest"
        private const val TRUSTED_PREFIX = "https://github.com/arshiatxd/discordshield/releases/download/"

        fun cleanupStaleDownloads(context: Context, minAgeMs: Long = 60_000L) {
            try {
                val dir = File(context.cacheDir, UPDATE_DIR)
                if (!dir.exists()) return
                val now = System.currentTimeMillis()
                dir.listFiles()?.forEach { file ->
                    if (minAgeMs <= 0L || now - file.lastModified() >= minAgeMs) {
                        file.delete()
                    }
                }
            } catch (_: Exception) {
            }
        }

        fun compareVersions(remote: String, local: String): Int {
            val r = parseSegments(remote) ?: return -1
            val l = parseSegments(local) ?: return 1
            for (i in 0 until maxOf(r.size, l.size)) {
                val rv = r.getOrElse(i) { 0 }
                val lv = l.getOrElse(i) { 0 }
                if (rv != lv) return rv.compareTo(lv)
            }
            return 0
        }

        fun parseRelease(jsonText: String, currentVersion: String): UpdateInfo? {
            return try {
                val root = JSONObject(jsonText)
                if (root.optBoolean("draft") || root.optBoolean("prerelease")) return null
                val tag = root.optString("tag_name")
                val cleaned = tag.trim().trimStart('v', 'V').substringBefore('-').substringBefore('+')
                if (parseSegments(cleaned) == null) return null
                if (compareVersions(cleaned, currentVersion) <= 0) return null

                val assets = root.optJSONArray("assets") ?: return null
                var bestUrl: String? = null
                var bestSize = 0L
                for (i in 0 until assets.length()) {
                    val asset = assets.getJSONObject(i)
                    val name = asset.optString("name")
                    val url = asset.optString("browser_download_url")
                    if (!url.startsWith(TRUSTED_PREFIX, ignoreCase = true)) continue
                    if (!name.endsWith(".apk", ignoreCase = true)) continue
                    bestUrl = url
                    bestSize = asset.optLong("size", 0L)
                    if (name.contains("discord", ignoreCase = true)) break
                }
                if (bestUrl == null) return null
                UpdateInfo(
                    version = cleaned,
                    tag = tag,
                    downloadUrl = bestUrl,
                    size = bestSize,
                    notes = summarizeNotes(root.optString("body"))
                )
            } catch (_: Exception) {
                null
            }
        }

        private fun parseSegments(value: String): List<Int>? {
            val clean = value.trim().trimStart('v', 'V').substringBefore('-').substringBefore('+').substringBefore(' ')
            if (clean.isEmpty()) return null
            val parts = clean.split('.')
            val nums = parts.map { it.toIntOrNull() ?: return null }
            return nums.takeIf { it.isNotEmpty() }
        }

        private fun summarizeNotes(body: String): String {
            if (body.isBlank()) return ""
            val lines = body.replace("\r", "").split('\n')
                .map { it.trim() }
                .filter { line ->
                    line.isNotEmpty() &&
                        !line.startsWith('#') &&
                        !line.all { it == '-' || it == '=' || it == ' ' }
                }
                .map { it.trimStart('*', '-', '>', ' ').replace("**", "").replace("`", "").trim() }
                .filter { it.isNotEmpty() }
                .take(5)
                .map { "\u2022 $it" }
            val joined = lines.joinToString("\n")
            return if (joined.length <= 420) joined else joined.take(420).trimEnd() + "\u2026"
        }

        private fun hasZipHeader(file: File): Boolean {
            return try {
                file.inputStream().use { it.read() == 0x50 && it.read() == 0x4B }
            } catch (_: Exception) {
                false
            }
        }
    }
}
