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
import android.provider.OpenableColumns
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.content.IntentCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import com.discordshield.app.data.PreferencesStore
import com.discordshield.app.engine.DiagnosticTracker
import com.discordshield.app.engine.ImportedProxyEntry
import com.discordshield.app.engine.ImportedProxyResult
import com.discordshield.app.engine.ProxyFileImporter
import com.discordshield.app.engine.UpdateInfo
import com.discordshield.app.engine.UpdateService
import com.discordshield.app.engine.XrayRunner
import com.discordshield.app.model.ConnectionPhase
import com.discordshield.app.service.DiscordShieldVpnService
import com.discordshield.app.ui.MainScreen
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File

class MainActivity : ComponentActivity() {
    private lateinit var prefs: PreferencesStore
    private val updateService = UpdateService(BuildConfig.VERSION_NAME)

    private var availableUpdate by mutableStateOf<UpdateInfo?>(null)
    private var showUpdateModal by mutableStateOf(false)
    private var updateDownloading by mutableStateOf(false)
    private var updateProgress by mutableFloatStateOf(0f)
    private var updateStatusText by mutableStateOf("")
    private var updatePrimaryLabel by mutableStateOf("Update")
    private var copiedNotice by mutableStateOf(false)
    private var showCustomProxy by mutableStateOf(false)
    private var importedEntries by mutableStateOf<List<ImportedProxyEntry>>(emptyList())
    private var importedIndex by mutableIntStateOf(0)
    private var customProxyEnabled by mutableStateOf(false)
    private var customProxyUri by mutableStateOf("")
    private var customProxyTesting by mutableStateOf(false)
    private var customProxyStatus by mutableStateOf("")
    private var customProxyStatusOk by mutableStateOf<Boolean?>(null)
    private var downloadJob: Job? = null
    private var testJob: Job? = null

    private val openProxyFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            importProxyFromUri(uri)
        }
    }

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
        DiscordShieldVpnService.updateSplitTunnel(true)

        if (savedInstanceState == null) {
            handleIncomingIntent(intent)
        }

        lifecycleScope.launch(Dispatchers.IO) {
            UpdateService.cleanupStaleDownloads(this@MainActivity, minAgeMs = 60_000L)
        }
        lifecycleScope.launch {
            val checkStart = System.currentTimeMillis()
            val info = updateService.checkForUpdate()
            val elapsed = System.currentTimeMillis() - checkStart
            if (info != null) {
                DiagnosticTracker.setUpdateStatus("available v${info.version} (${elapsed}ms)")
                availableUpdate = info
                showUpdateModal = true
                updatePrimaryLabel = "Update"
                updateStatusText = ""
            } else {
                DiagnosticTracker.setUpdateStatus("up-to-date or unreachable (${elapsed}ms)")
            }
        }

        setContent {
            val uiState by DiscordShieldVpnService.uiState.collectAsStateWithLifecycle()

            MainScreen(
                uiState = uiState,
                updateInfo = availableUpdate,
                showUpdateModal = showUpdateModal,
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
                showCustomProxy = showCustomProxy,
                importedEntries = importedEntries,
                importedIndex = importedIndex,
                onShowCustomProxyChange = { showCustomProxy = it },
                onCustomProxyImportFile = {
                    openProxyFileLauncher.launch(arrayOf("*/*"))
                },
                onImportedSelect = { idx ->
                    if (idx in importedEntries.indices) {
                        importedIndex = idx
                        customProxyUri = importedEntries[idx].uriOrJson
                        customProxyStatus = ""
                        customProxyStatusOk = null
                    }
                },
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
                onCustomProxyEnabledChange = { customProxyEnabled = it },
                onCustomProxyUriChange = {
                    importedEntries = emptyList()
                    importedIndex = 0
                    customProxyUri = it
                    customProxyStatus = ""
                    customProxyStatusOk = null
                },
                onCustomProxyPaste = {
                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    val clip = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim()
                    if (!clip.isNullOrEmpty()) {
                        importedEntries = emptyList()
                        importedIndex = 0
                        customProxyUri = clip
                        customProxyStatus = ""
                        customProxyStatusOk = null
                    }
                },
                onCustomProxyClear = {
                    importedEntries = emptyList()
                    importedIndex = 0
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
                    importedEntries = emptyList()
                    importedIndex = 0
                    customProxyEnabled = prefs.customProxyEnabled
                    customProxyUri = prefs.customProxyUri
                    customProxyStatus = ""
                    customProxyStatusOk = null
                },
                onCopyDiagnostics = {
                    val report = DiscordShieldVpnService.buildCurrentDiagnostics(this@MainActivity, BuildConfig.VERSION_NAME)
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
                        showUpdateModal = false
                    }
                },
                onUpdateNow = {
                    val info = availableUpdate ?: return@MainScreen
                    startUpdateDownload(info)
                },
                onUpdateFromMenu = {
                    val info = availableUpdate ?: return@MainScreen
                    showUpdateModal = true
                    if (!updateDownloading) {
                        startUpdateDownload(info)
                    }
                }
            )
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) return
        when (intent.action) {
            Intent.ACTION_SEND -> {
                val streamUri = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
                    ?: intent.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.uri
                if (streamUri != null) {
                    importProxyFromUri(streamUri)
                    return
                }
                val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT)
                if (!sharedText.isNullOrBlank()) {
                    importProxyFromText(sharedText, "Shared text")
                }
            }
            Intent.ACTION_VIEW -> {
                val data = intent.data ?: return
                val scheme = data.scheme?.lowercase()
                if (scheme == "vless" || scheme == "vmess" || scheme == "trojan" || scheme == "ss") {
                    importProxyFromText(data.toString(), "Shared link")
                } else if (scheme == "content" || scheme == "file") {
                    importProxyFromUri(data)
                }
            }
        }
    }

    private fun importProxyFromText(rawText: String, sourceName: String) {
        val result = ProxyFileImporter.importText(rawText, sourceName)
        result.onSuccess {
            DiagnosticTracker.setImportSummary("source=$sourceName bytes=${rawText.length} imported=${it.entries.size}")
        }.onFailure {
            DiagnosticTracker.setImportSummary("source=$sourceName bytes=${rawText.length} err=${it.message}")
        }
        applyImportResult(result)
    }

    private fun importProxyFromUri(uri: Uri) {
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val displayName = resolveDisplayName(uri)
                    val bytes = readBytesLimited(uri, ProxyFileImporter.MAX_FILE_BYTES + 1)
                    val res = ProxyFileImporter.importBytes(bytes, displayName)
                    res.onSuccess {
                        DiagnosticTracker.setImportSummary("file=$displayName bytes=${bytes.size} imported=${it.entries.size}")
                    }.onFailure { err ->
                        val hex = ProxyFileImporter.inspectHeaderHex(bytes)
                        DiagnosticTracker.setImportSummary("file=$displayName bytes=${bytes.size} magic=$hex err=${err.message}")
                    }
                    res.getOrThrow()
                }
            }
            applyImportResult(result)
        }
    }

    private fun applyImportResult(result: Result<ImportedProxyResult>) {
        showCustomProxy = true
        result.onSuccess { data ->
            importedEntries = data.entries
            importedIndex = 0
            customProxyUri = data.entries[0].uriOrJson
            customProxyEnabled = true
            customProxyStatusOk = true
            customProxyStatus = if (data.entries.size == 1) {
                "Imported from ${data.sourceName}"
            } else {
                "Imported ${data.entries.size} configs from ${data.sourceName}"
            }
        }.onFailure { err ->
            importedEntries = emptyList()
            importedIndex = 0
            customProxyStatusOk = false
            customProxyStatus = err.message ?: "Failed to import proxy file."
        }
    }

    private fun resolveDisplayName(uri: Uri): String {
        if (uri.scheme == "content") {
            runCatching {
                contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (idx >= 0) {
                            val name = cursor.getString(idx)
                            if (!name.isNullOrBlank()) return name
                        }
                    }
                }
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/')?.takeIf { it.isNotBlank() } ?: "Imported file"
    }

    private fun readBytesLimited(uri: Uri, maxBytes: Int): ByteArray {
        val stream = contentResolver.openInputStream(uri)
            ?: throw IllegalArgumentException("Could not open shared file.")
        return stream.use { input ->
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(8192)
            var total = 0
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                total += read
                if (total > maxBytes) {
                    throw IllegalArgumentException("File is too large (max 2 MB).")
                }
                output.write(buffer, 0, read)
            }
            output.toByteArray()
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
            putExtra(DiscordShieldVpnService.EXTRA_SPLIT_TUNNEL, true)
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
        showUpdateModal = false
        availableUpdate = null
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
