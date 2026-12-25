package com.discordshield.app.model

data class BypassStrategy(
    val label: String,
    val proxyArgs: List<String>
)

data class RegionOption(
    val code: String,
    val name: String,
    val shortName: String,
    val description: String,
    val strategies: List<BypassStrategy>
)
