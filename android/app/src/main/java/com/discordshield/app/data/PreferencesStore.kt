package com.discordshield.app.data

import android.content.Context

class PreferencesStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    var selectedRegionCode: String
        get() = prefs.getString(KEY_REGION, "AUTO") ?: "AUTO"
        set(value) {
            prefs.edit().putString(KEY_REGION, value).apply()
        }

    var splitTunnelEnabled: Boolean
        get() = prefs.getBoolean(KEY_SPLIT_TUNNEL, true)
        set(value) {
            prefs.edit().putBoolean(KEY_SPLIT_TUNNEL, value).apply()
        }

    companion object {
        private const val PREFS_NAME = "discord_shield_prefs"
        private const val KEY_REGION = "region_code"
        private const val KEY_SPLIT_TUNNEL = "split_tunnel_enabled"
    }
}
