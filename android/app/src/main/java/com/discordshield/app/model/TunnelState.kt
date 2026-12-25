package com.discordshield.app.model

enum class ConnectionPhase {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    FAILED
}

data class TunnelUiState(
    val phase: ConnectionPhase = ConnectionPhase.DISCONNECTED,
    val statusText: String = "DISCONNECTED",
    val subStatusText: String = "Ready for Auto-Detect",
    val buttonText: String = "Connect",
    val pillText: String = "",
    val pillVisible: Boolean = false,
    val latencyMs: Long = 0L,
    val activeProfileName: String = "Auto-Detect",
    val selectedRegionCode: String = "AUTO",
    val splitTunnelEnabled: Boolean = true,
    val canCancel: Boolean = false,
    val isBusy: Boolean = false
)
