package com.discordshield.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.discordshield.app.BuildConfig
import com.discordshield.app.MainActivity
import com.discordshield.app.R
import com.discordshield.app.core.ByeDpiNative
import com.discordshield.app.core.TProxyNative
import com.discordshield.app.data.PreferencesStore
import com.discordshield.app.engine.CleanDnsService
import com.discordshield.app.engine.DiagnosticTracker
import com.discordshield.app.engine.GatewayVerifier
import com.discordshield.app.engine.NetworkWatcher
import com.discordshield.app.engine.ProxyTransportKind
import com.discordshield.app.engine.ProxyUriParser
import com.discordshield.app.engine.RegionCatalog
import com.discordshield.app.engine.RouteMemory
import com.discordshield.app.engine.SocksRelayServer
import com.discordshield.app.engine.TelegramMtProxyRelay
import com.discordshield.app.engine.VoiceDecoyBuilder
import com.discordshield.app.engine.XrayRunner
import com.discordshield.app.model.BypassStrategy
import com.discordshield.app.model.ConnectionPhase
import com.discordshield.app.model.RegionOption
import com.discordshield.app.model.TlsFragmentMode
import com.discordshield.app.model.TunnelUiState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger

class DiscordShieldVpnService : VpnService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val dnsService = CleanDnsService(
        socketProtector = { protect(it) },
        datagramProtector = { protect(it) }
    )
    private val verifier = GatewayVerifier(LOCAL_SOCKS_PORT)
    private val diagnostics = DiagnosticTracker()
    private val xrayRunner = XrayRunner()
    private lateinit var prefs: PreferencesStore
    private lateinit var routeMemory: RouteMemory
    private lateinit var networkWatcher: NetworkWatcher
    private lateinit var telegramRelay: TelegramMtProxyRelay

    private var socksRelay: SocksRelayServer? = null
    private var tunFd: ParcelFileDescriptor? = null
    private var proxyThread: Thread? = null
    private var tunnelThread: Thread? = null
    private var connectJob: Job? = null
    private var pingJob: Job? = null
    private var recoverJob: Job? = null
    private var networkSwitchJob: Job? = null
    @Volatile private var activeRegionCode: String = ""
    @Volatile private var activeStrategyLabel: String = ""
    @Volatile private var activeNetworkKey: String = ""
    @Volatile private var lastAutoRecoverMs: Long = 0L
    @Volatile private var isCustomSession: Boolean = false

    override fun onCreate() {
        super.onCreate()
        prefs = PreferencesStore(this)
        routeMemory = RouteMemory(prefs.routeMemoryJson)
        telegramRelay = TelegramMtProxyRelay(cacheDir) { protect(it) }
        networkWatcher = NetworkWatcher(this) { isCellular, newKey ->
            onPhysicalNetworkChanged(isCellular, newKey)
        }
        ensureNotificationChannel()
        _uiState.update {
            val reg = RegionCatalog.find(prefs.selectedRegionCode)
            val customOn = prefs.customProxyEnabled && prefs.customProxyUri.isNotBlank()
            it.copy(
                selectedRegionCode = reg.code,
                splitTunnelEnabled = true,
                subStatusText = if (it.phase == ConnectionPhase.DISCONNECTED) {
                    if (customOn) "Ready for Custom Proxy" else "Ready for ${reg.shortName}"
                } else {
                    it.subStatusText
                }
            )
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_CONNECT -> {
                val regionCode = intent.getStringExtra(EXTRA_REGION) ?: prefs.selectedRegionCode
                val splitTunnel = true
                prefs.selectedRegionCode = regionCode
                prefs.splitTunnelEnabled = true
                startForegroundWithNotification("Connecting...", "Initializing bypass engine", includeDisconnect = true)
                beginConnect(regionCode, splitTunnel)
            }
            ACTION_DISCONNECT -> {
                disconnect("Discord traffic is direct")
            }
            ACTION_CANCEL -> {
                connectJob?.cancel()
                disconnect("Connection cancelled")
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        disconnect("VPN permission revoked")
        super.onRevoke()
    }

    override fun onDestroy() {
        pingJob?.cancel()
        recoverJob?.cancel()
        networkSwitchJob?.cancel()
        connectJob?.cancel()
        networkWatcher.stop()
        stopEnginesSync()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun isOnCellularNetwork(): Boolean {
        return try {
            val cm = getSystemService(ConnectivityManager::class.java) ?: return false
            val active = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(active) ?: return false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        } catch (_: Exception) {
            false
        }
    }

    private fun beginConnect(regionCode: String, splitTunnel: Boolean) {
        if (connectJob?.isActive == true) return
        pingJob?.cancel()

        val selected = RegionCatalog.find(regionCode)
        val isAuto = selected.code == RegionCatalog.AUTO_CODE
        val isCellular = isOnCellularNetwork()
        val networkLabel = if (isCellular) "Cellular" else "Wi-Fi"
        val customEnabled = prefs.customProxyEnabled && prefs.customProxyUri.isNotBlank()
        isCustomSession = customEnabled
        activeNetworkKey = networkWatcher.currentKey()
        activeRegionCode = selected.code
        activeStrategyLabel = ""

        _uiState.update {
            it.copy(
                phase = ConnectionPhase.CONNECTING,
                statusText = "CONNECTING...",
                subStatusText = if (customEnabled) "Starting custom proxy" else "Starting Discord Shield engine",
                buttonText = "Connecting...",
                pillText = if (customEnabled) "Initializing custom proxy" else "Initializing bypass engine",
                pillVisible = true,
                selectedRegionCode = selected.code,
                splitTunnelEnabled = splitTunnel,
                canCancel = true,
                isBusy = true
            )
        }

        connectJob = serviceScope.launch {
            try {
                stopEnginesSync()
                dnsService.clearCache()
                val relay = ensureRelayStarted(selected.code)

                var connected = false
                var latency = 0L
                var failure = "Discord Gateway unreachable."
                var activeProfile = selected.shortName

                if (customEnabled) {
                    val parsedResult = ProxyUriParser.parse(prefs.customProxyUri)
                    val parsed = parsedResult.getOrElse {
                        diagnostics.beginSession(BuildConfig.VERSION_NAME, selected.code, splitTunnel, networkLabel, "invalid")
                        throw IllegalArgumentException(it.message ?: "Invalid custom proxy URI")
                    }
                    diagnostics.beginSession(BuildConfig.VERSION_NAME, selected.code, splitTunnel, networkLabel, parsed.protocolLabel)
                    _uiState.update {
                        it.copy(
                            subStatusText = "Connecting via ${parsed.protocolLabel}",
                            pillText = "Custom Proxy (${parsed.protocolLabel})",
                            pillVisible = true
                        )
                    }

                    val stepStart = System.currentTimeMillis()
                    when (parsed.kind) {
                        ProxyTransportKind.XRAY -> {
                            val xrayPort = SocksRelayServer.reserveFreeLoopbackPort()
                            val startRes = xrayRunner.start(applicationInfo.nativeLibraryDir, cacheDir, parsed, xrayPort)
                            if (startRes.isFailure) {
                                failure = startRes.exceptionOrNull()?.message ?: "Xray failed to start"
                                diagnostics.recordStep("CUSTOM", parsed.protocolLabel, false, System.currentTimeMillis() - stepStart, false, failure)
                            } else {
                                relay.setUpstream(
                                    SocksRelayServer.UpstreamConfig(
                                        mode = SocksRelayServer.UpstreamMode.SOCKS5,
                                        host = "127.0.0.1",
                                        port = xrayPort,
                                        routeAllThroughUpstream = !splitTunnel
                                    )
                                )
                            }
                        }
                        ProxyTransportKind.SOCKS5 -> {
                            relay.setUpstream(
                                SocksRelayServer.UpstreamConfig(
                                    mode = SocksRelayServer.UpstreamMode.SOCKS5,
                                    host = parsed.host,
                                    port = parsed.port,
                                    username = parsed.username,
                                    password = parsed.password,
                                    routeAllThroughUpstream = !splitTunnel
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
                                    password = parsed.password,
                                    routeAllThroughUpstream = !splitTunnel
                                )
                            )
                        }
                    }

                    if (relay.getUpstream().port > 0) {
                        _uiState.update { it.copy(buttonText = "Verifying...") }
                        val result = verifier.verify(2)
                        val elapsed = System.currentTimeMillis() - stepStart
                        diagnostics.recordStep("CUSTOM", parsed.protocolLabel, true, elapsed, result.success, result.detail)
                        recordRelayDiagnostics(relay)
                        if (result.success) {
                            connected = true
                            latency = result.latencyMs
                            activeProfile = "Custom Proxy (${parsed.protocolLabel})"
                        } else {
                            failure = result.detail
                        }
                    }
                } else {
                    diagnostics.beginSession(BuildConfig.VERSION_NAME, selected.code, splitTunnel, networkLabel, "off")
                    val queue = buildStrategyQueue(selected, isCellular, activeNetworkKey)
                    val multiStep = queue.size > 1

                    for ((index, pair) in queue.withIndex()) {
                        val (region, strategy) = pair
                        _uiState.update {
                            it.copy(
                                subStatusText = if (multiStep) {
                                    "Testing (${index + 1}/${queue.size}): ${region.shortName} (${strategy.label})"
                                } else {
                                    "Applying ${region.shortName}"
                                },
                                pillText = "${region.description} \u2022 $networkLabel",
                                pillVisible = true
                            )
                        }

                        val stepStart = System.currentTimeMillis()
                        val alive: Boolean
                        if (strategy.fragmentMode != TlsFragmentMode.NONE) {
                            stopByeDpiSync()
                            relay.setTimedFragment(strategy.fragmentMode)
                            alive = true
                        } else {
                            val backendPort = SocksRelayServer.reserveFreeLoopbackPort()
                            relay.setBackendPort(backendPort)

                            val fullArgs = buildList {
                                add(strategy.proxyArgs.first())
                                add("-i")
                                add("127.0.0.1")
                                add("-p")
                                add(backendPort.toString())
                                addAll(strategy.proxyArgs.drop(1))
                            }.toTypedArray()

                            startByeDpi(fullArgs)
                            alive = waitForLoopbackPort(backendPort, if (multiStep) 1400L else 1800L)
                            if (!alive) {
                                val elapsed = System.currentTimeMillis() - stepStart
                                failure = "Proxy engine exited"
                                diagnostics.recordStep(region.code, strategy.label, false, elapsed, false, failure)
                                stopByeDpiSync()
                                continue
                            }
                        }

                        _uiState.update { it.copy(buttonText = "Verifying...") }
                        val result = verifier.verify(if (multiStep) 1 else 2)
                        val elapsed = System.currentTimeMillis() - stepStart
                        diagnostics.recordStep(region.code, strategy.label, alive, elapsed, result.success, result.detail)
                        recordRelayDiagnostics(relay)

                        if (result.success) {
                            connected = true
                            latency = result.latencyMs
                            activeRegionCode = region.code
                            activeStrategyLabel = strategy.label
                            routeMemory.recordSuccess(activeNetworkKey, region.code, strategy.label)
                            prefs.routeMemoryJson = routeMemory.toJson()
                            activeProfile = if (isAuto) "Auto (${region.shortName})" else "${region.shortName} \u2022 ${strategy.label}"
                            break
                        } else {
                            failure = result.detail
                            routeMemory.recordFailure(activeNetworkKey, region.code, strategy.label)
                            prefs.routeMemoryJson = routeMemory.toJson()
                            stopByeDpiSync()
                            delay(200L)
                        }
                    }
                }

                if (!connected) {
                    stopEnginesSync()
                    _uiState.update {
                        it.copy(
                            phase = ConnectionPhase.FAILED,
                            statusText = "CONNECTION FAILED",
                            subStatusText = failure,
                            buttonText = "Retry Connection",
                            pillText = "Verification failed \u2022 Engine reset",
                            pillVisible = true,
                            latencyMs = 0L,
                            canCancel = false,
                            isBusy = false
                        )
                    }
                    stopForegroundAndSelf()
                    return@launch
                }

                startVpnTunnel(splitTunnel)
                recordRelayDiagnostics(relay)
                if (!customEnabled) {
                    telegramRelay.startBackgroundProbe(serviceScope, LOCAL_SOCKS_PORT)
                    networkWatcher.start()
                }

                val pillLabel = if (customEnabled) "$activeProfile  \u2022  Active" else "$activeProfile  \u2022  Bypass active"
                _uiState.update {
                    it.copy(
                        phase = ConnectionPhase.CONNECTED,
                        statusText = "CONNECTED",
                        subStatusText = "Gateway verified  \u2022  $latency ms latency",
                        buttonText = "Disconnect",
                        pillText = pillLabel,
                        pillVisible = true,
                        latencyMs = latency,
                        activeProfileName = activeProfile,
                        canCancel = false,
                        isBusy = false
                    )
                }
                startForegroundWithNotification(
                    "Connected \u2022 $latency ms",
                    "$activeProfile \u2022 Tap Disconnect to stop",
                    includeDisconnect = true
                )
                startBackgroundPing(activeProfile)
            } catch (_: CancellationException) {
                stopEnginesSync()
                _uiState.update {
                    it.copy(
                        phase = ConnectionPhase.DISCONNECTED,
                        statusText = "DISCONNECTED",
                        subStatusText = "Connection cancelled",
                        buttonText = "Connect",
                        pillVisible = false,
                        latencyMs = 0L,
                        canCancel = false,
                        isBusy = false
                    )
                }
                stopForegroundAndSelf()
            } catch (e: Exception) {
                stopEnginesSync()
                diagnostics.recordStep(selected.code, "init", false, 0L, false, e.message ?: "error")
                _uiState.update {
                    it.copy(
                        phase = ConnectionPhase.FAILED,
                        statusText = "CONNECTION FAILED",
                        subStatusText = "Error: ${e.message ?: "VPN setup failed"}",
                        buttonText = "Retry Connection",
                        pillText = "Verification failed \u2022 Engine reset",
                        pillVisible = true,
                        latencyMs = 0L,
                        canCancel = false,
                        isBusy = false
                    )
                }
                stopForegroundAndSelf()
            }
        }
    }

    private suspend fun waitForLoopbackPort(port: Int, timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        var sawRunning = false
        while (System.currentTimeMillis() < deadline) {
            val running = ByeDpiNative.jniIsRunning()
            if (running) {
                sawRunning = true
                val ready = try {
                    Socket().use { s ->
                        s.connect(InetSocketAddress("127.0.0.1", port), 150)
                        true
                    }
                } catch (_: Exception) {
                    false
                }
                if (ready) return true
            } else if (sawRunning) {
                return false
            }
            delay(50L)
        }
        return ByeDpiNative.jniIsRunning()
    }

    private suspend fun startVpnTunnel(splitTunnel: Boolean) {
        val builder = Builder()
            .setSession("Discord Shield")
            .setMtu(TUN_MTU)
            .addAddress(TUN_IPV4, 32)
            .addRoute("0.0.0.0", 0)
            .addAddress(TUN_IPV6, 128)
            .addRoute("::", 0)
            .addDnsServer(MAPDNS_IPV4)
            .setConfigureIntent(openAppPendingIntent())

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        if (splitTunnel) {
            var addedCount = 0
            for (pkg in SPLIT_TUNNEL_PACKAGES) {
                if (pkg == packageName) continue
                if (isPackageInstalled(pkg)) {
                    try {
                        builder.addAllowedApplication(pkg)
                        addedCount++
                    } catch (_: PackageManager.NameNotFoundException) {
                    }
                }
            }
            if (addedCount == 0) {
                try {
                    builder.addDisallowedApplication(packageName)
                } catch (_: PackageManager.NameNotFoundException) {
                }
            }
        } else {
            try {
                builder.addDisallowedApplication(packageName)
            } catch (_: PackageManager.NameNotFoundException) {
            }
        }

        val pfd = builder.establish() ?: throw IllegalStateException("Android refused to establish the VPN interface.")
        tunFd = pfd

        val config = buildString {
            appendLine("tunnel:")
            appendLine("  mtu: $TUN_MTU")
            appendLine("  ipv4: $TUN_IPV4")
            appendLine("  ipv6: '$TUN_IPV6'")
            appendLine("socks5:")
            appendLine("  port: $LOCAL_SOCKS_PORT")
            appendLine("  address: 127.0.0.1")
            appendLine("  udp: 'udp'")
            appendLine("mapdns:")
            appendLine("  address: $MAPDNS_IPV4")
            appendLine("  port: 53")
            appendLine("  network: 198.18.128.0")
            appendLine("  netmask: 255.255.128.0")
            appendLine("  cache-size: 10000")
            appendLine("misc:")
            appendLine("  task-stack-size: 86016")
        }

        val libPath = File(applicationInfo.nativeLibraryDir, "libhev-socks5-tunnel.so").absolutePath
        val fdNum = pfd.fd
        val rcHolder = AtomicInteger(0)
        val thread = Thread({
            rcHolder.set(TProxyNative.startTunnel(libPath, config, fdNum))
        }, "DiscordShield-HevTunnel").apply {
            isDaemon = true
            start()
        }
        tunnelThread = thread

        val deadline = System.currentTimeMillis() + 500L
        while (System.currentTimeMillis() < deadline) {
            if (TProxyNative.isTunnelRunning()) return
            if (!thread.isAlive) break
            delay(25L)
        }

        if (!thread.isAlive && rcHolder.get() != 0) {
            val err = try { TProxyNative.getLastError() } catch (_: Throwable) { "" }
            try { tunFd?.close() } catch (_: Exception) {}
            tunFd = null
            tunnelThread = null
            throw IllegalStateException("TUN tunnel failed (rc=${rcHolder.get()}: $err)")
        }
    }

    private fun recordRelayDiagnostics(relay: SocksRelayServer) {
        val tunStats = try {
            TProxyNative.getTunnelStats()
        } catch (_: Throwable) {
            LongArray(4)
        }
        val tunErr = try {
            TProxyNative.getLastError()
        } catch (_: Throwable) {
            ""
        }
        val txPkts = if (tunStats.isNotEmpty()) tunStats[0] else 0L
        val rxPkts = if (tunStats.size >= 3) tunStats[2] else 0L
        diagnostics.setStats(
            dohSummary = dnsService.lastDohSummary,
            connections = relay.connectionCount(),
            proxied = relay.proxiedCount(),
            direct = relay.directCount(),
            dohCount = dnsService.dohCount(),
            edgeCount = dnsService.edgeCount(),
            voice = relay.voiceStats(),
            txPackets = txPkts,
            rxPackets = rxPkts,
            tunnelErr = tunErr,
            failed = relay.failedCount()
        )
    }

    private fun onPhysicalNetworkChanged(isCellular: Boolean, newKey: String) {
        if (isCustomSession || _uiState.value.phase != ConnectionPhase.CONNECTED) return
        networkSwitchJob?.cancel()
        networkSwitchJob = serviceScope.launch {
            delay(1500L)
            if (_uiState.value.phase != ConnectionPhase.CONNECTED || isCustomSession) return@launch
            activeNetworkKey = newKey
            dnsService.clearCache()
            val ping = verifier.ping()
            if (ping > 0L) return@launch
            DiagnosticTracker.recordEvent("NET", "switch recovery network=$newKey cell=$isCellular")
            hotSwapBackendForNetwork(isCellular, newKey)
        }
    }

    private suspend fun hotSwapBackendForNetwork(isCellular: Boolean, networkKey: String) {
        if (recoverJob?.isActive == true) return
        val relay = socksRelay ?: return
        val now = System.currentTimeMillis()
        if (now - lastAutoRecoverMs < 15_000L) return
        lastAutoRecoverMs = now
        val selected = RegionCatalog.find(prefs.selectedRegionCode)
        val queue = buildStrategyQueue(selected, isCellular, networkKey)
        for ((region, strategy) in queue) {
            if (_uiState.value.phase != ConnectionPhase.CONNECTED || isCustomSession) return
            if (strategy.fragmentMode != TlsFragmentMode.NONE) {
                stopByeDpiSync()
                relay.setTimedFragment(strategy.fragmentMode)
            } else {
                val backendPort = SocksRelayServer.reserveFreeLoopbackPort()
                val fullArgs = buildList {
                    add(strategy.proxyArgs.first())
                    add("-i")
                    add("127.0.0.1")
                    add("-p")
                    add(backendPort.toString())
                    addAll(strategy.proxyArgs.drop(1))
                }.toTypedArray()

                startByeDpi(fullArgs)
                val alive = waitForLoopbackPort(backendPort, 1400L)
                if (!alive) {
                    stopByeDpiSync()
                    continue
                }
                relay.setBackendPort(backendPort)
            }
            val result = verifier.verify(1)
            if (result.success) {
                activeRegionCode = region.code
                activeStrategyLabel = strategy.label
                routeMemory.recordSuccess(networkKey, region.code, strategy.label)
                prefs.routeMemoryJson = routeMemory.toJson()
                val label = if (selected.code == RegionCatalog.AUTO_CODE) {
                    "Auto (${region.shortName})"
                } else {
                    "${region.shortName} \u2022 ${strategy.label}"
                }
                _uiState.update {
                    if (it.phase != ConnectionPhase.CONNECTED) it else it.copy(
                        latencyMs = result.latencyMs,
                        activeProfileName = label,
                        pillText = "$label  \u2022  Bypass active",
                        subStatusText = "Gateway verified  \u2022  ${result.latencyMs} ms latency"
                    )
                }
                DiagnosticTracker.recordEvent("RECOVER", "hot-swap ok ${region.code}/${strategy.label} ${result.latencyMs}ms")
                return
            }
            routeMemory.recordFailure(networkKey, region.code, strategy.label)
            prefs.routeMemoryJson = routeMemory.toJson()
            stopByeDpiSync()
        }
    }

    private fun startBackgroundPing(activeProfile: String) {
        pingJob?.cancel()
        pingJob = serviceScope.launch {
            var consecutiveFailures = 0
            while (true) {
                delay(15_000L)
                if (_uiState.value.phase != ConnectionPhase.CONNECTED) break
                val latency = verifier.ping()
                socksRelay?.let { recordRelayDiagnostics(it) }
                if (latency <= 0) {
                    consecutiveFailures++
                    val now = System.currentTimeMillis()
                    if (consecutiveFailures >= 2 && !isCustomSession && now - lastAutoRecoverMs >= 60_000L) {
                        consecutiveFailures = 0
                        routeMemory.recordFailure(activeNetworkKey, activeRegionCode, activeStrategyLabel)
                        prefs.routeMemoryJson = routeMemory.toJson()
                        dnsService.clearCache()
                        DiagnosticTracker.recordEvent("RECOVER", "stall detected on $activeRegionCode/$activeStrategyLabel")
                        recoverJob = serviceScope.launch {
                            hotSwapBackendForNetwork(isOnCellularNetwork(), activeNetworkKey)
                        }
                    }
                    continue
                }
                consecutiveFailures = 0
                _uiState.update {
                    if (it.phase != ConnectionPhase.CONNECTED) it else it.copy(
                        latencyMs = latency,
                        subStatusText = "Gateway verified  \u2022  $latency ms latency"
                    )
                }
                updateNotification(
                    "Connected \u2022 $latency ms",
                    "$activeProfile \u2022 Tap Disconnect to stop",
                    includeDisconnect = true
                )
            }
        }
    }

    private fun disconnect(subStatus: String) {
        pingJob?.cancel()
        recoverJob?.cancel()
        networkSwitchJob?.cancel()
        connectJob?.cancel()
        networkWatcher.stop()
        serviceScope.launch {
            stopEnginesSync()
            _uiState.update {
                it.copy(
                    phase = ConnectionPhase.DISCONNECTED,
                    statusText = "DISCONNECTED",
                    subStatusText = subStatus,
                    buttonText = "Connect",
                    pillVisible = false,
                    latencyMs = 0L,
                    canCancel = false,
                    isBusy = false
                )
            }
            withContext(Dispatchers.Main) {
                stopForegroundAndSelf()
            }
        }
    }

    private fun ensureRelayStarted(regionCode: String): SocksRelayServer {
        socksRelay?.let { return it }
        val quic = try {
            VoiceDecoyBuilder.buildQuicInitial(VoiceDecoyBuilder.pickSniForRegion(regionCode))
        } catch (_: Throwable) {
            loadAssetOrFallback("drover-packet.bin", 1200)
        }
        val stun = try {
            VoiceDecoyBuilder.buildStunBindingRequest()
        } catch (_: Throwable) {
            loadAssetOrFallback("stun.bin", 100)
        }
        val dtls = loadAssetOrFallback("dtls_clienthello_w3_org.bin", 226)
        return SocksRelayServer(
            dnsService = dnsService,
            listenPort = LOCAL_SOCKS_PORT,
            quicDecoy = quic,
            stunDecoy = stun,
            dtlsDecoy = dtls,
            socketProtector = { protect(it) },
            datagramProtector = { protect(it) },
            telegramRelay = telegramRelay
        ).also {
            it.start()
            socksRelay = it
        }
    }

    private fun loadAssetOrFallback(name: String, fallbackSize: Int): ByteArray {
        return try {
            assets.open(name).use { it.readBytes() }
        } catch (_: Exception) {
            ByteArray(fallbackSize)
        }
    }

    private fun startByeDpi(args: Array<String>) {
        stopByeDpiSync()
        proxyThread = Thread({
            ByeDpiNative.jniStartProxy(args)
        }, "DiscordShield-ByeDPI").apply {
            isDaemon = true
            start()
        }
    }

    private fun stopByeDpiSync() {
        try {
            ByeDpiNative.jniStopProxy()
        } catch (_: Throwable) {
        }
        proxyThread?.let { thread ->
            try { thread.join(1200L) } catch (_: InterruptedException) {}
        }
        proxyThread = null
    }

    private fun stopEnginesSync() {
        telegramRelay.stop()
        networkWatcher.stop()
        try {
            TProxyNative.stopTunnel()
        } catch (_: Throwable) {
        }
        tunnelThread?.let { thread ->
            try { thread.join(1000L) } catch (_: InterruptedException) {}
        }
        tunnelThread = null

        try {
            tunFd?.close()
        } catch (_: Exception) {
        }
        tunFd = null

        socksRelay?.stop()
        socksRelay = null
        xrayRunner.stop()
        stopByeDpiSync()
    }

    private suspend fun buildStrategyQueue(
        selected: RegionOption,
        preferCellular: Boolean,
        networkKey: String = ""
    ): List<Pair<RegionOption, BypassStrategy>> {
        val regions = if (selected.code == RegionCatalog.AUTO_CODE) {
            _uiState.update { it.copy(subStatusText = "Detecting your network") }
            RegionCatalog.buildAutoQueue()
        } else {
            listOf(selected)
        }
        val list = regions.flatMap { region ->
            RegionCatalog.orderedStrategies(region, preferCellular).map { region to it }
        }.toMutableList()
        val remembered = routeMemory.getRemembered(networkKey)
        if (remembered != null) {
            val idx = list.indexOfFirst { (region, strategy) ->
                region.code.equals(remembered.regionCode, ignoreCase = true) &&
                    strategy.label == remembered.strategyLabel
            }
            if (idx > 0) {
                val promoted = list.removeAt(idx)
                list.add(0, promoted)
            }
        }
        return list
    }

    private fun isPackageInstalled(pkg: String): Boolean {
        return try {
            packageManager.getPackageInfo(pkg, 0)
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                setShowBadge(false)
                description = "Persistent status notification while Discord Shield tunnel is active"
            }
            manager.createNotificationChannel(channel)
        }
    }

    private fun startForegroundWithNotification(title: String, body: String, includeDisconnect: Boolean) {
        val notification = buildNotification(title, body, includeDisconnect)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(title: String, body: String, includeDisconnect: Boolean) {
        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIFICATION_ID, buildNotification(title, body, includeDisconnect))
    }

    private fun buildNotification(title: String, body: String, includeDisconnect: Boolean): Notification {
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        builder
            .setSmallIcon(R.drawable.ic_shield_notification)
            .setContentTitle("Discord Shield \u2022 $title")
            .setContentText(body)
            .setContentIntent(openAppPendingIntent())
            .setOngoing(true)
            .setOnlyAlertOnce(true)

        if (includeDisconnect) {
            val stopIntent = Intent(this, DiscordShieldVpnService::class.java).apply {
                action = ACTION_DISCONNECT
            }
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            val stopPending = PendingIntent.getService(this, 10, stopIntent, flags)
            val action = Notification.Action.Builder(
                null,
                "Disconnect",
                stopPending
            ).build()
            builder.addAction(action)
        }
        return builder.build()
    }

    private fun openAppPendingIntent(): PendingIntent {
        val intent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        return PendingIntent.getActivity(
            this,
            0,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
    }

    private fun stopForegroundAndSelf() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
        stopSelf()
    }

    companion object {
        const val ACTION_CONNECT = "com.discordshield.app.CONNECT"
        const val ACTION_DISCONNECT = "com.discordshield.app.DISCONNECT"
        const val ACTION_CANCEL = "com.discordshield.app.CANCEL"
        const val EXTRA_REGION = "region_code"
        const val EXTRA_SPLIT_TUNNEL = "split_tunnel"

        private const val LOCAL_SOCKS_PORT = 1080
        private const val TUN_MTU = 1400
        private const val TUN_IPV4 = "198.18.0.1"
        private const val TUN_IPV6 = "fc00::1"
        private const val MAPDNS_IPV4 = "198.18.0.2"
        private const val CHANNEL_ID = "discord_shield_vpn"
        private const val NOTIFICATION_ID = 1001

        private val _uiState = MutableStateFlow(TunnelUiState())
        val uiState: StateFlow<TunnelUiState> = _uiState.asStateFlow()

        @Volatile
        private var lastDiagnosticsProvider: ((Context?) -> String)? = null

        fun updateRegionSelection(code: String, customProxyActive: Boolean = false) {
            val reg = RegionCatalog.find(code)
            _uiState.update {
                it.copy(
                    selectedRegionCode = reg.code,
                    subStatusText = if (it.phase == ConnectionPhase.DISCONNECTED || it.phase == ConnectionPhase.FAILED) {
                        if (customProxyActive) "Ready for Custom Proxy" else "Ready for ${reg.shortName}"
                    } else {
                        it.subStatusText
                    }
                )
            }
        }

        fun updateSplitTunnel(enabled: Boolean) {
            _uiState.update { it.copy(splitTunnelEnabled = enabled) }
        }

        fun buildCurrentDiagnostics(context: Context?, fallbackVersion: String): String {
            return lastDiagnosticsProvider?.invoke(context)
                ?: buildString {
                    val s = _uiState.value
                    appendLine("Discord Shield Android Diagnostics")
                    appendLine("Version: v$fallbackVersion")
                    appendLine("Android: ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})")
                    appendLine("Device: ${Build.MANUFACTURER} ${Build.MODEL} | ABIs: ${Build.SUPPORTED_ABIS.joinToString(",")}")
                    if (context != null) {
                        appendLine("Native Cores: ${DiagnosticTracker.describeNativeCores(context)}")
                        appendLine("Active Network: ${DiagnosticTracker.describeActiveNetwork(context)}")
                    }
                    appendLine("Region: ${s.selectedRegionCode}")
                    appendLine("Split Tunnel: ${if (s.splitTunnelEnabled) "Discord & browsers" else "All apps"}")
                    appendLine("Status: ${s.statusText} - ${s.subStatusText}")
                    DiagnosticTracker.appendGlobalSections(this)
                    DiagnosticTracker.appendRecentEvents(this)
                }.trimEnd()
        }

        val SPLIT_TUNNEL_PACKAGES = listOf(
            "com.discord",
            "com.discord.beta",
            "com.discord.canary",
            "com.android.chrome",
            "com.chrome.beta",
            "com.chrome.dev",
            "org.mozilla.firefox",
            "org.mozilla.firefox_beta",
            "com.brave.browser",
            "com.microsoft.emmx",
            "com.opera.browser",
            "com.opera.mini.native",
            "com.sec.android.app.sbrowser",
            "com.vivaldi.browser",
            "com.duckduckgo.mobile.android",
            "com.kiwibrowser.browser",
            "com.yandex.browser",
            "com.mi.globalbrowser",
            "com.android.browser",
            "com.huawei.browser",
            "org.telegram.messenger",
            "org.telegram.messenger.web",
            "org.thunderdog.challegram",
            "org.telegram.plus",
            "tw.nekomimi.nekogram",
            "com.exteragram.messenger",
            "nekox.messenger",
            "xyz.nextalone.nagram",
            "uz.unnarsx.cherrygram",
            "com.radolyn.ayugram",
            "ir.ilmili.telegraph"
        )
    }

    init {
        lastDiagnosticsProvider = { ctx -> diagnostics.buildReport(ctx) }
    }
}
