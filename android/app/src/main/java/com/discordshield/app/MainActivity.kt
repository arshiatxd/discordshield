package com.discordshield.app

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import com.discordshield.app.data.PreferencesStore
import com.discordshield.app.engine.UpdateInfo
import com.discordshield.app.engine.UpdateService
import com.discordshield.app.engine.XrayRunner
import com.discordshield.app.model.ConnectionPhase
import com.discordshield.app.service.DiscordShieldVpnService
import com.discordshield.app.ui.MainScreen
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.io.File

class MainActivity : ComponentActivity() {
    private lateinit var prefs: PreferencesStore
    private val updateService = UpdateService(BuildConfig.VERSION_NAME)

    private var pendingUpdate by mutableStateOf<UpdateInfo?>(null)
    private var updateDownloading by mutableStateOf(false)
    private var updateProgress by mutableFloatStateOf(0f)
    private var updateStatusText by mutableStateOf("")
    private var updatePrimaryLabel by mutableStateOf("Update")
    private var copiedNotice by mutableStateOf(false)
    private var customProxyEnabled by mutableStateOf(false)
    private var customProxyUri by mutableStateOf("")
    private var customProxyTesting by mutableStateOf(false)
    private var customProxyStatus by mutableStateOf("")
    private var customProxyStatusOk by mutableStateOf<Boolean?>(null)
    private var downloadJob: Job? = null
    private var testJob: Job? = null

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            dispatchVpnConnect()
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        prepareAndConnect()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT)
        )
        super.onCreate(savedInstanceState)

        prefs = PreferencesStore(this)
        customProxyEnabled = prefs.customProxyEnabled
        customProxyUri = prefs.customProxyUri
        DiscordShieldVpnService.updateRegionSelection(
            prefs.selectedRegionCode,
            customProxyActive = customProxyEnabled && customProxyUri.isNotBlank()
        )
        DiscordShieldVpnService.updateSplitTunnel(prefs.splitTunnelEnabled)

        UpdateService.cleanupStaleDownloads(this, minAgeMs = 60_000L)
        lifecycleScope.launch {
            delay(2000L)
            val info = updateService.checkForUpdate()
            if (info != null) {
                pendingUpdate = info
                updatePrimaryLabel = "Update"
                updateStatusText = ""
            }
        }

        setContent {
            val uiState by DiscordShieldVpnService.uiState.collectAsStateWithLifecycle()

            MainScreen(
                uiState = uiState,
                updateInfo = pendingUpdate,
                updateDownloading = updateDownloading,
                updateProgress = updateProgress,
                updateStatusText = updateStatusText,
                updatePrimaryLabel = updatePrimaryLabel,
                copiedNotice = copiedNotice,
                customProxyEnabled = customProxyEnabled,
                customProxyUri = customProxyUri,
                customProxyTesting = customProxyTesting,
                customProxyStatus = customProxyStatus,
                customProxyStatusOk = customProxyStatusOk,
                onConnectClick = {
                    val phase = uiState.phase
                    if (phase == ConnectionPhase.CONNECTED) {
                        sendServiceAction(DiscordShieldVpnService.ACTION_DISCONNECT)
                    } else if (phase != ConnectionPhase.CONNECTING) {
                        requestNotificationThenConnect()
                    }
                },
                onCancelClick = {
                    sendServiceAction(DiscordShieldVpnService.ACTION_CANCEL)
                },
                onRegionSelected = { region ->
                    prefs.selectedRegionCode = region.code
                    DiscordShieldVpnService.updateRegionSelection(
                        region.code,
                        customProxyActive = prefs.customProxyEnabled && prefs.customProxyUri.isNotBlank()
                    )
                },
                onSplitTunnelChanged = { enabled ->
                    prefs.splitTunnelEnabled = enabled
                    DiscordShieldVpnService.updateSplitTunnel(enabled)
                },
                onCustomProxyEnabledChange = { customProxyEnabled = it },
                onCustomProxyUriChange = {
                    customProxyUri = it
                    customProxyStatus = ""
                    customProxyStatusOk = null
                },
                onCustomProxyPaste = {
                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    val clip = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim()
                    if (!clip.isNullOrEmpty()) {
                        customProxyUri = clip
                        customProxyStatus = ""
                        customProxyStatusOk = null
                    }
                },
                onCustomProxyClear = {
                    customProxyUri = ""
                    customProxyStatus = ""
                    customProxyStatusOk = null
                },
                onCustomProxyTest = {
                    if (!customProxyTesting) {
                        testJob?.cancel()
                        customProxyTesting = true
                        customProxyStatus = "Testing connection to Discord Gateway..."
                        customProxyStatusOk = null
                        testJob = lifecycleScope.launch {
                            val (ok, msg) = XrayRunner.testCustomProxy(this@MainActivity, customProxyUri)
                            customProxyTesting = false
                            customProxyStatus = msg
                            customProxyStatusOk = ok
                        }
                    }
                },
                onCustomProxySave = {
                    val cleaned = customProxyUri.trim()
                    customProxyUri = cleaned
                    prefs.customProxyUri = cleaned
                    prefs.customProxyEnabled = customProxyEnabled && cleaned.isNotEmpty()
                    customProxyEnabled = prefs.customProxyEnabled
                    DiscordShieldVpnService.updateRegionSelection(
                        prefs.selectedRegionCode,
                        customProxyActive = prefs.customProxyEnabled
                    )
                },
                onCustomProxyOpened = {
                    customProxyEnabled = prefs.customProxyEnabled
                    customProxyUri = prefs.customProxyUri
                    customProxyStatus = ""
                    customProxyStatusOk = null
                },
                onCopyDiagnostics = {
                    val report = DiscordShieldVpnService.buildCurrentDiagnostics(BuildConfig.VERSION_NAME)
                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    cm.setPrimaryClip(ClipData.newPlainText("Discord Shield Diagnostics", report))
                    lifecycleScope.launch {
                        copiedNotice = true
                        delay(2000L)
                        copiedNotice = false
                    }
                },
                onOpenGitHub = {
                    openUrl(REPOSITORY_URL)
                },
                onUpdateLater = {
                    if (updateDownloading) {
                        downloadJob?.cancel()
                        updateDownloading = false
                        updatePrimaryLabel = "Update"
                        updateStatusText = "Download cancelled."
                    } else {
                        pendingUpdate = null
                    }
                },
                onUpdateNow = {
                    val info = pendingUpdate ?: return@MainScreen
                    startUpdateDownload(info)
                }
            )
        }
    }

    private fun requestNotificationThenConnect() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                return
            }
        }
        prepareAndConnect()
    }

    private fun prepareAndConnect() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            vpnPermissionLauncher.launch(intent)
        } else {
            dispatchVpnConnect()
        }
    }

    private fun dispatchVpnConnect() {
        val intent = Intent(this, DiscordShieldVpnService::class.java).apply {
            action = DiscordShieldVpnService.ACTION_CONNECT
            putExtra(DiscordShieldVpnService.EXTRA_REGION, prefs.selectedRegionCode)
            putExtra(DiscordShieldVpnService.EXTRA_SPLIT_TUNNEL, prefs.splitTunnelEnabled)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    private fun sendServiceAction(action: String) {
        val intent = Intent(this, DiscordShieldVpnService::class.java).apply {
            this.action = action
        }
        startService(intent)
    }

    private fun startUpdateDownload(info: UpdateInfo) {
        if (updateDownloading) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !packageManager.canRequestPackageInstalls()) {
            val settingsIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:$packageName")
            )
            startActivity(settingsIntent)
            updateStatusText = "Allow installing unknown apps, then tap Update again."
            return
        }

        updateDownloading = true
        updateProgress = 0f
        updateStatusText = "Downloading APK..."
        downloadJob = lifecycleScope.launch {
            try {
                val apkFile = updateService.downloadApk(this@MainActivity, info) { frac ->
                    updateProgress = frac
                    updateStatusText = "Downloading APK... ${(frac * 100).toInt()}%"
                }
                updateDownloading = false
                launchApkInstaller(apkFile)
            } catch (e: Exception) {
                updateDownloading = false
                updatePrimaryLabel = "Retry"
                updateStatusText = "Download failed: ${e.message ?: "error"}"
            }
        }
    }

    private fun launchApkInstaller(apkFile: File) {
        val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", apkFile)
        val installIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        startActivity(installIntent)
        pendingUpdate = null
    }

    private fun openUrl(url: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (_: Exception) {
        }
    }

    companion object {
        private const val REPOSITORY_URL = "https://github.com/arshiatxd/discordshield"
    }
}
