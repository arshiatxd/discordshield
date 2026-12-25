package com.discordshield.app.engine

import android.os.Build
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

class DiagnosticTracker {
    private data class StepRecord(
        val regionCode: String,
        val strategyLabel: String,
        val proxyAlive: Boolean,
        val elapsedMs: Long,
        val success: Boolean,
        val detail: String
    )

    private val lock = Any()
    private val steps = mutableListOf<StepRecord>()
    private var appVersion = "2.0.0"
    private var regionCode = "AUTO"
    private var startedUtc = ""
    private var dohStatus = "pending"
    private var splitTunnel = true
    private var totalConnections = 0L
    private var dohResolutions = 0L
    private var edgeFallbacks = 0L
    private var voiceStats = UdpVoiceRelay.VoiceStats(0, 0, 0, 0, 0)

    fun beginSession(version: String, region: String, splitTunnelEnabled: Boolean) {
        val sdf = SimpleDateFormat("yyyy-MM-dd HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        synchronized(lock) {
            appVersion = version.trimStart('v', 'V')
            regionCode = region
            splitTunnel = splitTunnelEnabled
            startedUtc = sdf.format(Date())
            dohStatus = "pending"
            totalConnections = 0L
            dohResolutions = 0L
            edgeFallbacks = 0L
            voiceStats = UdpVoiceRelay.VoiceStats(0, 0, 0, 0, 0)
            steps.clear()
        }
    }

    fun setStats(
        dohSummary: String,
        connections: Long,
        dohCount: Long,
        edgeCount: Long,
        voice: UdpVoiceRelay.VoiceStats
    ) {
        synchronized(lock) {
            dohStatus = dohSummary
            totalConnections = connections
            dohResolutions = dohCount
            edgeFallbacks = edgeCount
            voiceStats = voice
        }
    }

    fun recordStep(
        region: String,
        strategyLabel: String,
        proxyAlive: Boolean,
        elapsedMs: Long,
        success: Boolean,
        detail: String
    ) {
        synchronized(lock) {
            if (steps.size >= 24) steps.removeAt(0)
            steps.add(StepRecord(region, strategyLabel, proxyAlive, elapsedMs, success, detail))
        }
    }

    fun buildReport(): String = synchronized(lock) {
        val sb = StringBuilder()
        sb.appendLine("Discord Shield Android Diagnostics")
        sb.appendLine("Version: v$appVersion")
        sb.appendLine("Android: ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})")
        sb.appendLine("Region: $regionCode")
        sb.appendLine("Split Tunnel: ${if (splitTunnel) "Discord & browsers" else "All apps"}")
        sb.appendLine("Started: $startedUtc")
        sb.appendLine("DoH: $dohStatus")
        sb.appendLine("Relay: connections=$totalConnections, doh=$dohResolutions, edge_fallback=$edgeFallbacks")
        sb.appendLine("UDP Desync: active (packets=${voiceStats.packets}, discovery=${voiceStats.discovery}, stun=${voiceStats.stun}, dtls=${voiceStats.dtls}, dns_answered=${voiceStats.dnsAnswered})")
        sb.appendLine("Steps:")
        if (steps.isEmpty()) {
            sb.appendLine("  (none)")
        } else {
            for (step in steps) {
                val tag = if (step.success) "[PASS]" else "[FAIL]"
                val state = if (step.proxyAlive) "alive" else "down"
                val suffix = if (step.detail.isBlank()) "" else " - ${step.detail}"
                sb.appendLine("  $tag ${step.regionCode}/${step.strategyLabel} proxy=$state ${step.elapsedMs}ms$suffix")
            }
        }
        sb.toString().trimEnd()
    }
}
