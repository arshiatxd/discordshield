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

    var customProxyEnabled: Boolean
        get() = prefs.getBoolean(KEY_CUSTOM_PROXY_ENABLED, false)
        set(value) {
            prefs.edit().putBoolean(KEY_CUSTOM_PROXY_ENABLED, value).apply()
        }

    var customProxyUri: String
        get() = prefs.getString(KEY_CUSTOM_PROXY_URI, "") ?: ""
        set(value) {
            prefs.edit().putString(KEY_CUSTOM_PROXY_URI, value).apply()
        }

    var routeMemoryJson: String
        get() = prefs.getString(KEY_ROUTE_MEMORY, "") ?: ""
        set(value) {
            prefs.edit().putString(KEY_ROUTE_MEMORY, value).apply()
        }

    companion object {
        private const val PREFS_NAME = "discord_shield_prefs"
        private const val KEY_REGION = "region_code"
        private const val KEY_SPLIT_TUNNEL = "split_tunnel_enabled"
        private const val KEY_CUSTOM_PROXY_ENABLED = "custom_proxy_enabled"
        private const val KEY_CUSTOM_PROXY_URI = "custom_proxy_uri"
        private const val KEY_ROUTE_MEMORY = "route_memory_json"
    }
}
