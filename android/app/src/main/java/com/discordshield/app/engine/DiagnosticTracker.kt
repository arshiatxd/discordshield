package com.discordshield.app.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import java.io.File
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
    private var appVersion = "2.0.2"
    private var regionCode = "AUTO"
    private var networkType = "Wi-Fi"
    private var customProxyStatus = "off"
    private var startedUtc = ""
    private var dohStatus = "pending"
    private var splitTunnel = true
    private var totalConnections = 0L
    private var proxiedConnections = 0L
    private var directConnections = 0L
    private var failedConnections = 0L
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
        synchronized(lock) {
            appVersion = version.trimStart('v', 'V')
            regionCode = region
            splitTunnel = splitTunnelEnabled
            networkType = network
            customProxyStatus = customProxy
            startedUtc = formatUtcNow()
            dohStatus = "pending"
            totalConnections = 0L
            proxiedConnections = 0L
            directConnections = 0L
            failedConnections = 0L
            dohResolutions = 0L
            edgeFallbacks = 0L
            tunTxPackets = 0L
            tunRxPackets = 0L
            tunError = ""
            voiceStats = UdpVoiceRelay.VoiceStats(0, 0, 0, 0, 0)
            steps.clear()
        }
        recordEvent("SESSION", "start region=$region network=$network custom=$customProxy")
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
        tunnelErr: String = "",
        failed: Long = 0L
    ) {
        synchronized(lock) {
            dohStatus = dohSummary
            totalConnections = connections
            proxiedConnections = proxied
            directConnections = direct
            failedConnections = failed
            dohResolutions = dohCount
            edgeFallbacks = edgeCount
            voiceStats = voice
            tunTxPackets = txPackets
            tunRxPackets = rxPackets
            tunError = sanitize(tunnelErr)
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
        val clean = sanitize(detail)
        synchronized(lock) {
            if (steps.size >= 24) steps.removeAt(0)
            steps.add(StepRecord(region, strategyLabel, proxyAlive, elapsedMs, success, clean))
        }
        val tag = if (success) "PASS" else "FAIL"
        recordEvent("STEP", "$tag $region/$strategyLabel proxy=${if (proxyAlive) "alive" else "down"} ${elapsedMs}ms $clean".trim())
    }

    fun buildReport(context: Context? = null): String = synchronized(lock) {
        val sb = StringBuilder()
        sb.appendLine("Discord Shield Android Diagnostics")
        sb.appendLine("Version: v$appVersion")
        sb.appendLine("Android: ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})")
        sb.appendLine("Device: ${Build.MANUFACTURER} ${Build.MODEL} | ABIs: ${Build.SUPPORTED_ABIS.joinToString(",")}")
        if (context != null) {
            sb.appendLine("Native Cores: ${describeNativeCores(context)}")
            sb.appendLine("Active Network: ${describeActiveNetwork(context)}")
        }
        sb.appendLine("Session Network: $networkType")
        sb.appendLine("Custom Proxy: $customProxyStatus")
        sb.appendLine("Region: $regionCode")
        sb.appendLine("Split Tunnel: ${if (splitTunnel) "Discord & browsers" else "All apps"}")
        sb.appendLine("Started: $startedUtc")
        sb.appendLine("DoH: $dohStatus")
        sb.appendLine("Relay: connections=$totalConnections, proxied=$proxiedConnections, direct=$directConnections, failed=$failedConnections, doh=$dohResolutions, edge_fallback=$edgeFallbacks")
        val tunSuffix = if (tunError.isBlank()) "" else " err=$tunError"
        sb.appendLine("TUN: tx_pkts=$tunTxPackets, rx_pkts=$tunRxPackets$tunSuffix")
        sb.appendLine("UDP Desync: active (packets=${voiceStats.packets}, discovery=${voiceStats.discovery}, stun=${voiceStats.stun}, dtls=${voiceStats.dtls}, dns_answered=${voiceStats.dnsAnswered})")
        appendGlobalSections(sb)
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
        appendRecentEvents(sb)
        sb.toString().trimEnd()
    }

    companion object {
        private const val MAX_EVENTS = 60
        private const val MAX_XRAY_LINES = 15
        private const val MAX_RELAY_ERRORS = 5

        private val logLock = Any()
        private val events = ArrayDeque<String>(MAX_EVENTS)
        private val xrayLines = ArrayDeque<String>(MAX_XRAY_LINES)
        private val relayErrors = ArrayDeque<String>(MAX_RELAY_ERRORS)

        @Volatile private var lastUpdateStatus: String = "pending"
        @Volatile private var lastImportSummary: String = ""
        @Volatile private var lastCustomProxyTest: String = ""
        @Volatile private var lastXraySummary: String = ""
        @Volatile private var lastXrayExitCode: Int? = null

        private val UUID_REGEX = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        private val USER_INFO_REGEX = Regex("://[^/@\\s]+:[^/@\\s]+@")
        private val QUERY_SECRET_REGEX = Regex("(?i)([?&](?:password|publicKey|shortId|pbk|sid|id)=)[^&\\s#]+")
        private val JSON_SECRET_REGEX = Regex("(?i)(\"(?:password|publicKey|shortId|pbk|sid|id)\"\\s*:\\s*\")[^\"]*(\")")

        fun sanitize(input: String?): String {
            if (input.isNullOrBlank()) return ""
            var cleaned = input.trim().replace("\r", " ").replace("\n", " ")
            cleaned = USER_INFO_REGEX.replace(cleaned, "://<redacted>@")
            cleaned = QUERY_SECRET_REGEX.replace(cleaned) { "${it.groupValues[1]}<redacted>" }
            cleaned = JSON_SECRET_REGEX.replace(cleaned) { "${it.groupValues[1]}<redacted>${it.groupValues[2]}" }
            cleaned = UUID_REGEX.replace(cleaned, "<uuid>")
            return cleaned
        }

        fun formatUtcNow(): String {
            val sdf = SimpleDateFormat("yyyy-MM-dd HH:mm:ss'Z'", Locale.US)
            sdf.timeZone = TimeZone.getTimeZone("UTC")
            return sdf.format(Date())
        }

        private fun formatUtcShort(): String {
            val sdf = SimpleDateFormat("HH:mm:ss.SSS'Z'", Locale.US)
            sdf.timeZone = TimeZone.getTimeZone("UTC")
            return sdf.format(Date())
        }

        fun recordEvent(tag: String, message: String) {
            val entry = "${formatUtcShort()} [$tag] ${sanitize(message)}"
            synchronized(logLock) {
                if (events.size >= MAX_EVENTS) events.removeFirst()
                events.addLast(entry)
            }
        }

        fun setUpdateStatus(status: String) {
            val clean = sanitize(status)
            lastUpdateStatus = clean
            recordEvent("UPDATE", clean)
        }

        fun setImportSummary(summary: String) {
            val clean = sanitize(summary)
            lastImportSummary = clean
            recordEvent("IMPORT", clean)
        }

        fun setCustomProxyTest(summary: String) {
            val clean = sanitize(summary)
            lastCustomProxyTest = clean
            recordEvent("PROXY-TEST", clean)
        }

        fun beginXrayRun(configSummary: String) {
            val clean = sanitize(configSummary)
            synchronized(logLock) {
                lastXraySummary = clean
                lastXrayExitCode = null
                xrayLines.clear()
            }
            recordEvent("XRAY", "start $clean")
        }

        fun appendXrayLine(line: String) {
            val clean = sanitize(line)
            if (clean.isEmpty()) return
            synchronized(logLock) {
                if (xrayLines.size >= MAX_XRAY_LINES) xrayLines.removeFirst()
                xrayLines.addLast(clean)
            }
        }

        fun setXrayExit(exitCode: Int) {
            synchronized(logLock) {
                lastXrayExitCode = exitCode
            }
            recordEvent("XRAY", "exit code=$exitCode")
        }

        fun recordRelayError(error: String) {
            val clean = sanitize(error)
            if (clean.isEmpty()) return
            synchronized(logLock) {
                if (relayErrors.size >= MAX_RELAY_ERRORS) relayErrors.removeFirst()
                relayErrors.addLast("${formatUtcShort()} $clean")
            }
        }

        fun clearForTest() {
            synchronized(logLock) {
                events.clear()
                xrayLines.clear()
                relayErrors.clear()
                lastUpdateStatus = "pending"
                lastImportSummary = ""
                lastCustomProxyTest = ""
                lastXraySummary = ""
                lastXrayExitCode = null
            }
        }

        fun snapshotEvents(): List<String> = synchronized(logLock) { events.toList() }

        fun appendGlobalSections(sb: StringBuilder) {
            sb.appendLine("Update Check: $lastUpdateStatus")
            if (lastImportSummary.isNotBlank()) {
                sb.appendLine("Last Import: $lastImportSummary")
            }
            if (lastCustomProxyTest.isNotBlank()) {
                sb.appendLine("Last Proxy Test: $lastCustomProxyTest")
            }
            synchronized(logLock) {
                if (lastXraySummary.isNotBlank() || xrayLines.isNotEmpty()) {
                    val exitStr = lastXrayExitCode?.toString() ?: "running/none"
                    sb.appendLine("Xray Core: $lastXraySummary (exit=$exitStr)")
                    for (line in xrayLines) {
                        sb.appendLine("  | $line")
                    }
                }
                if (relayErrors.isNotEmpty()) {
                    sb.appendLine("Recent Relay Errors:")
                    for (err in relayErrors) {
                        sb.appendLine("  ! $err")
                    }
                }
            }
        }

        fun appendRecentEvents(sb: StringBuilder) {
            synchronized(logLock) {
                if (events.isEmpty()) return
                sb.appendLine("Recent Events:")
                val start = maxOf(0, events.size - 30)
                var idx = 0
                for (ev in events) {
                    if (idx >= start) sb.appendLine("  $ev")
                    idx++
                }
            }
        }

        fun describeNativeCores(context: Context): String {
            return try {
                val dir = File(context.applicationInfo.nativeLibraryDir)
                val xray = File(dir, "libxray.so")
                val bye = File(dir, "libbyedpi.so")
                val hev = File(dir, "libhev-socks5-tunnel.so")
                val fmt: (File) -> String = { f -> if (f.exists()) "${f.length()}B" else "missing" }
                "libxray=${fmt(xray)}, libbyedpi=${fmt(bye)}, libhev=${fmt(hev)}"
            } catch (_: Exception) {
                "unavailable"
            }
        }

        fun describeActiveNetwork(context: Context): String {
            return try {
                val cm = context.getSystemService(ConnectivityManager::class.java) ?: return "unknown"
                val net = cm.activeNetwork ?: return "none"
                val caps = cm.getNetworkCapabilities(net)
                val props = cm.getLinkProperties(net)
                val transport = when {
                    caps == null -> "unknown"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Cellular"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
                    else -> "Other"
                }
                val validated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
                val metered = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
                val dns = props?.dnsServers?.joinToString(",") { it.hostAddress ?: "" }.orEmpty().ifBlank { "none" }
                val mtu = props?.mtu ?: 0
                "$transport validated=$validated metered=$metered mtu=$mtu dns=[$dns]"
            } catch (_: Exception) {
                "unavailable"
            }
        }
    }
}
