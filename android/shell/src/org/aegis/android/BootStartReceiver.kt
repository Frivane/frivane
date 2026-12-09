package org.aegis.android

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

class BootStartReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) {
            return
        }
        DeviceKeystore.attach(context)
        val json = runCatching { AegisNative.nativeStatus(context.filesDir.absolutePath) }.getOrNull() ?: return
        if (!json.contains("\"autostart\":true") || !json.contains("\"enrolled\":true")) {
            return
        }
        if (VpnService.prepare(context) != null) {
            return
        }
        AegisVpnService.start(context, !json.contains("\"lan\":false"))
    }
}
