package com.discordshield.app.model

enum class TlsFragmentMode {
    NONE,
    SNI_TIMED,
    MICRO_TIMED
}

data class BypassStrategy(
    val label: String,
    val proxyArgs: List<String> = emptyList(),
    val cellularFriendly: Boolean = false,
    val fragmentMode: TlsFragmentMode = TlsFragmentMode.NONE
)

data class RegionOption(
    val code: String,
    val name: String,
    val shortName: String,
    val description: String,
    val strategies: List<BypassStrategy>
)
