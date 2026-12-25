package com.discordshield.app.model

data class BypassStrategy(
    val label: String,
    val proxyArgs: List<String>,
    val cellularFriendly: Boolean = false
)

data class RegionOption(
    val code: String,
    val name: String,
    val shortName: String,
    val description: String,
    val strategies: List<BypassStrategy>
)
