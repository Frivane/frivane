package org.aegis.android

import android.app.Application
import android.net.VpnService
import kotlin.concurrent.thread

/**
 * Every start of the process (the app, the tile, the watchdog alarm, boot)
 * checks whether the user left the VPN on while its service is gone. On the
 * stock Android 13 and 15 emulators a killed process did not get its VPN
 * service back: no sticky restart was scheduled, and a later process start
 * for the tile did not run it either.
 */
class AegisApp : Application() {
    override fun onCreate() {
        super.onCreate()
        thread(name = "aegis-restore", isDaemon = true) {
            if (!Wanted.get(this) || AegisVpnService.present()) {
                return@thread
            }
            if (runCatching { VpnService.prepare(this) }.getOrNull() != null) {
                return@thread
            }
            runCatching { AegisVpnService.restore(this) }
        }
    }
}
