package com.discordshield.app.service

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.discordshield.app.MainActivity
import com.discordshield.app.data.PreferencesStore
import com.discordshield.app.model.ConnectionPhase

class DiscordShieldTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        syncTile()
    }

    override fun onClick() {
        super.onClick()
        val state = DiscordShieldVpnService.uiState.value
        if (state.phase == ConnectionPhase.CONNECTED || state.phase == ConnectionPhase.CONNECTING) {
            val stopIntent = Intent(this, DiscordShieldVpnService::class.java).apply {
                action = DiscordShieldVpnService.ACTION_DISCONNECT
            }
            startService(stopIntent)
            syncTile(Tile.STATE_INACTIVE, "Discord Shield")
            return
        }

        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            val launch = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startActivityAndCollapse(android.app.PendingIntent.getActivity(this, 1, launch, android.app.PendingIntent.FLAG_IMMUTABLE))
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(launch)
            }
            return
        }

        val prefs = PreferencesStore(this)
        val startIntent = Intent(this, DiscordShieldVpnService::class.java).apply {
            action = DiscordShieldVpnService.ACTION_CONNECT
            putExtra(DiscordShieldVpnService.EXTRA_REGION, prefs.selectedRegionCode)
            putExtra(DiscordShieldVpnService.EXTRA_SPLIT_TUNNEL, prefs.splitTunnelEnabled)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(startIntent)
        } else {
            startService(startIntent)
        }
        syncTile(Tile.STATE_ACTIVE, "Connecting...")
    }

    private fun syncTile(
        overrideState: Int? = null,
        overrideSubtitle: String? = null
    ) {
        val tile = qsTile ?: return
        val phase = DiscordShieldVpnService.uiState.value.phase
        tile.state = overrideState ?: when (phase) {
            ConnectionPhase.CONNECTED, ConnectionPhase.CONNECTING -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = overrideSubtitle ?: when (phase) {
                ConnectionPhase.CONNECTED -> "${DiscordShieldVpnService.uiState.value.latencyMs} ms"
                ConnectionPhase.CONNECTING -> "Connecting"
                else -> "Disconnected"
            }
        }
        tile.updateTile()
    }
}
