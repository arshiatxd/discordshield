package com.discordshield.app.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.telephony.TelephonyManager

class NetworkWatcher(
    private val context: Context,
    private val onNetworkChanged: (isCellular: Boolean, networkKey: String) -> Unit
) {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    private val lock = Any()
    private val networks = HashMap<Network, NetworkCapabilities>()
    private var current: Network? = null
    private var seenBefore = false
    private var registered = false

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            synchronized(lock) { networks[network] = capabilities }
            recompute()
        }

        override fun onLost(network: Network) {
            synchronized(lock) { networks.remove(network) }
            recompute()
        }
    }

    fun start() {
        synchronized(lock) {
            if (registered || connectivity == null) return
            seenBefore = false
            networks.clear()
            current = null
            registered = true
        }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        try {
            connectivity?.registerNetworkCallback(request, callback)
        } catch (_: Exception) {
            synchronized(lock) { registered = false }
        }
    }

    fun stop() {
        val shouldUnregister = synchronized(lock) {
            val was = registered
            registered = false
            networks.clear()
            current = null
            was
        }
        if (shouldUnregister) {
            try {
                connectivity?.unregisterNetworkCallback(callback)
            } catch (_: Exception) {
            }
        }
    }

    fun currentKey(): String {
        val (net, caps) = synchronized(lock) { current to networks[current] }
        val activeNet = net ?: connectivity?.activeNetwork
        val activeCaps = caps ?: activeNet?.let { connectivity?.getNetworkCapabilities(it) }
        if (activeNet == null || activeCaps == null) return "unknown"
        return keyFor(activeNet, activeCaps)
    }

    private fun keyFor(network: Network, caps: NetworkCapabilities): String {
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> {
                val tm = context.getSystemService(TelephonyManager::class.java)
                val op = try { tm?.networkOperator.orEmpty() } catch (_: Exception) { "" }
                "cell:${op.ifBlank { "unknown" }}"
            }
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> {
                val link = try { connectivity?.getLinkProperties(network) } catch (_: Exception) { null }
                val gw = link?.routes?.firstOrNull { it.isDefaultRoute && it.gateway != null }?.gateway?.hostAddress ?: "none"
                val dns = link?.dnsServers?.firstOrNull()?.hostAddress ?: "none"
                "wifi:$gw/$dns"
            }
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "other"
        }
    }

    private fun recompute() {
        val transition = synchronized(lock) {
            val best = networks.entries.minByOrNull { rank(it.value) }
            val next = best?.key
            if (next == current) return
            current = next
            if (next == null || best == null) return
            val changed = seenBefore
            seenBefore = true
            if (!changed) return
            val isCell = best.value.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) &&
                !best.value.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
            isCell to keyFor(next, best.value)
        }
        onNetworkChanged(transition.first, transition.second)
    }

    private fun rank(caps: NetworkCapabilities): Int = when {
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 0
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 1
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 2
        else -> 3
    }
}
