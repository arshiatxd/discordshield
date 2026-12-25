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
    private var networkType = "Wi-Fi"
    private var customProxyStatus = "off"
    private var startedUtc = ""
    private var dohStatus = "pending"
    private var splitTunnel = true
    private var totalConnections = 0L
    private var proxiedConnections = 0L
    private var directConnections = 0L
    private var dohResolutions = 0L
    private var edgeFallbacks = 0L
    private var tunTxPackets = 0L
    private var tunRxPackets = 0L
    private var tunError = ""
    private var voiceStats = UdpVoiceRelay.VoiceStats(0, 0, 0, 0, 0)

    fun beginSession(
        version: String,
        region: String,
        splitTunnelEnabled: Boolean,
        network: String = "Wi-Fi",
        customProxy: String = "off"
    ) {
        val sdf = SimpleDateFormat("yyyy-MM-dd HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        synchronized(lock) {
            appVersion = version.trimStart('v', 'V')
            regionCode = region
            splitTunnel = splitTunnelEnabled
            networkType = network
            customProxyStatus = customProxy
            startedUtc = sdf.format(Date())
            dohStatus = "pending"
            totalConnections = 0L
            proxiedConnections = 0L
            directConnections = 0L
            dohResolutions = 0L
            edgeFallbacks = 0L
            tunTxPackets = 0L
            tunRxPackets = 0L
            tunError = ""
            voiceStats = UdpVoiceRelay.VoiceStats(0, 0, 0, 0, 0)
            steps.clear()
        }
    }

    fun setStats(
        dohSummary: String,
        connections: Long,
        proxied: Long,
        direct: Long,
        dohCount: Long,
        edgeCount: Long,
        voice: UdpVoiceRelay.VoiceStats,
        txPackets: Long = 0L,
        rxPackets: Long = 0L,
        tunnelErr: String = ""
    ) {
        synchronized(lock) {
            dohStatus = dohSummary
            totalConnections = connections
            proxiedConnections = proxied
            directConnections = direct
            dohResolutions = dohCount
            edgeFallbacks = edgeCount
            voiceStats = voice
            tunTxPackets = txPackets
            tunRxPackets = rxPackets
            tunError = tunnelErr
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
        sb.appendLine("Network: $networkType")
        sb.appendLine("Custom Proxy: $customProxyStatus")
        sb.appendLine("Region: $regionCode")
        sb.appendLine("Split Tunnel: ${if (splitTunnel) "Discord & browsers" else "All apps"}")
        sb.appendLine("Started: $startedUtc")
        sb.appendLine("DoH: $dohStatus")
        sb.appendLine("Relay: connections=$totalConnections, proxied=$proxiedConnections, direct=$directConnections, doh=$dohResolutions, edge_fallback=$edgeFallbacks")
        val tunSuffix = if (tunError.isBlank()) "" else " err=$tunError"
        sb.appendLine("TUN: tx_pkts=$tunTxPackets, rx_pkts=$tunRxPackets$tunSuffix")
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
