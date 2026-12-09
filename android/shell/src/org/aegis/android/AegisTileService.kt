package org.aegis.android

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

class AegisTileService : TileService() {
    override fun attachBaseContext(newBase: android.content.Context) {
        super.attachBaseContext(withLanguage(newBase))
    }

    override fun onStartListening() {
        val tile = qsTile ?: return
        val json = runCatching { AegisNative.nativeStatus(filesDir.absolutePath) }.getOrNull().orEmpty()
        val on = json.contains("\"phase\":\"protected\"") || json.contains("\"phase\":\"connecting\"")
        tile.state = if (on) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = getString(resources.getIdentifier("app_name", "string", packageName))
        tile.updateTile()
    }

    override fun onClick() {
        val json = runCatching { AegisNative.nativeStatus(filesDir.absolutePath) }.getOrNull().orEmpty()
        val on = json.contains("\"running\":true")
        if (on) {
            AegisVpnService.stop(this)
            onStartListening()
            return
        }
        if (!json.contains("\"enrolled\":true")) {
            openApp(false)
            return
        }
        val consent = VpnService.prepare(this)
        if (consent != null) {
            openApp(true)
            return
        }
        val lan = !json.contains("\"lan\":false")
        AegisVpnService.start(this, lan)
        onStartListening()
    }

    private fun openApp(startTunnel: Boolean) {
        val intent = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            .putExtra("start_tunnel", startTunnel)
        if (Build.VERSION.SDK_INT >= 34) {
            val pending = PendingIntent.getActivity(this, 2, intent, PendingIntent.FLAG_IMMUTABLE)
            startActivityAndCollapse(pending)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}
