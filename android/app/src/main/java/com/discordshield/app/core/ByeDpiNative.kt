package com.discordshield.app.core

object ByeDpiNative {
    init {
        System.loadLibrary("byedpi")
    }

    external fun jniStartProxy(args: Array<String>): Int
    external fun jniStopProxy(): Int
    external fun jniIsRunning(): Boolean
    external fun jniSendUdpWithTtl(
        fd: Int,
        data: ByteArray,
        length: Int,
        host: String,
        port: Int,
        ttl: Int
    ): Int
}
