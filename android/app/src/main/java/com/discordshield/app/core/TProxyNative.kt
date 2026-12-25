package com.discordshield.app.core

object TProxyNative {
    init {
        System.loadLibrary("byedpi")
    }

    external fun startTunnel(libPath: String, config: String, fd: Int): Int
    external fun stopTunnel()
    external fun isTunnelRunning(): Boolean
    external fun getTunnelStats(): LongArray
    external fun getLastError(): String
}
