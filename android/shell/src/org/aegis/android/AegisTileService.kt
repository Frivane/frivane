package org.aegis.android

import android.app.PendingIntent
import android.content.ComponentName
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
        val model = status()
        // Active means "a tap disconnects", which a held tunnel needs as well.
        // The line below the name says whether the connection is confirmed.
        tile.state = if (model.running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = text("app_name")
        if (Build.VERSION.SDK_INT >= 29) {
            tile.subtitle = text(
                when {
                    !model.running -> "phase_disconnected"
                    model.code == Trouble.OPEN.code -> "phase_error"
                    model.phase == "protected" -> "phase_protected"
                    model.phase == "error" -> "phase_held"
                    else -> "phase_connecting"
                },
            )
        }
        tile.updateTile()
    }

    override fun onClick() {
        val model = status()
        if (model.running) {
            AegisVpnService.stop(this)
            onStartListening()
            return
        }
        if (!model.enrolled) {
            openApp(false)
            return
        }
        val consent = VpnService.prepare(this)
        if (consent != null) {
            openApp(true)
            return
        }
        AegisVpnService.start(this, model.lan)
        onStartListening()
    }

    private fun status(): Model {
        val json = runCatching { AegisNative.nativeStatus(filesDir.absolutePath) }.getOrNull().orEmpty()
        return shown(parseModel(json), AegisVpnService.trouble())
    }

    private fun text(name: String): String {
        return getString(resources.getIdentifier(name, "string", packageName))
    }

    private fun openApp(startTunnel: Boolean) {
        val entry = if (startTunnel) {
            ComponentName(packageName, TILE_ENTRY)
        } else {
            ComponentName(this, MainActivity::class.java)
        }
        val intent = Intent().setComponent(entry).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            val pending = PendingIntent.getActivity(this, 2, intent, PendingIntent.FLAG_IMMUTABLE)
            startActivityAndCollapse(pending)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}
