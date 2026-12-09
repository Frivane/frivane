package org.aegis.android

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.SystemClock
import java.io.File

/**
 * The user's last choice: VPN on or off. A sticky restart, the watchdog and
 * a package update reconnect only while this says on. Disconnect (app,
 * notification, tile) and a revoke from system settings write off.
 */
object Wanted {
    private const val NAME = "vpn_wanted"

    fun get(context: Context): Boolean {
        return runCatching { File(context.filesDir, NAME).readText().trim() == "on" }.getOrDefault(false)
    }

    fun set(context: Context, on: Boolean) {
        runCatching {
            val file = File(context.filesDir, NAME)
            val value = if (on) "on\n" else "off\n"
            if (file.isFile && file.readText() == value) {
                return
            }
            val temp = File(context.filesDir, "$NAME.tmp")
            temp.writeText(value)
            temp.setReadable(false, false)
            temp.setReadable(true, true)
            temp.setWritable(false, false)
            temp.setWritable(true, true)
            if (!temp.renameTo(file)) {
                temp.delete()
            }
        }
    }
}

/**
 * Brings the VPN back if the process was killed and the system did not
 * restart the service. On the stock Android 13, 15 and 16 emulators a
 * killed AEGIS process got no sticky restart: the system's VPN unbinds from
 * the service when the tun closes, before the activity manager handles the
 * death, and the service record was left with no process and no scheduled
 * restart. Always-on VPN did not restart it either.
 *
 * An inexact alarm allowed while idle, only while the user wants the VPN:
 * about every minute while the device is awake (the system may add up to
 * three quarters of the interval), and in Doze no more often than the
 * system allows (about every nine minutes). When the service is alive the
 * check only schedules the next one. A plain job was tried and dropped: the
 * job scheduler batched it (min_ready_cpu_only_jobs_count) and it did not run
 * within three minutes of a kill.
 */
object Watchdog {
    const val ACTION_ALARM = "org.aegis.android.WATCHDOG"
    private const val ALARM_MS = 60 * 1000L

    fun schedule(context: Context) {
        val manager = context.getSystemService(AlarmManager::class.java) ?: return
        runCatching {
            manager.setAndAllowWhileIdle(
                AlarmManager.ELAPSED_REALTIME_WAKEUP,
                SystemClock.elapsedRealtime() + ALARM_MS,
                pending(context),
            )
        }
    }

    fun cancel(context: Context) {
        val manager = context.getSystemService(AlarmManager::class.java) ?: return
        runCatching { manager.cancel(pending(context)) }
    }

    /** One check: restore the service if the user wants it and it is gone. */
    fun check(context: Context) {
        if (!Wanted.get(context)) {
            return
        }
        if (VpnService.prepare(context) != null) {
            // Consent is gone (another VPN app, or the user revoked it).
            Wanted.set(context, false)
            cancel(context)
            return
        }
        if (!AegisVpnService.present()) {
            // A VPN app with the user's consent may start its foreground
            // service from the background (OP_ACTIVATE_VPN).
            runCatching { AegisVpnService.restore(context) }
        }
        schedule(context)
    }

    private fun pending(context: Context): PendingIntent {
        val intent = Intent(context, WatchdogReceiver::class.java).setAction(ACTION_ALARM)
        return PendingIntent.getBroadcast(
            context,
            4,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }
}

class WatchdogReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Watchdog.ACTION_ALARM && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        Watchdog.check(context)
    }
}
