package com.discordshield.app.core

object TProxyNative {
    init {
        System.loadLibrary("byedpi")
    }

    external fun startTunnel(config: String, fd: Int): Int
    external fun stopTunnel()
}
