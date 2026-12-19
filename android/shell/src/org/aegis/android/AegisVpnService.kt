package org.aegis.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * The VPN service. All tunnel work (stop, establish, start) runs on one
 * control thread, never on the main thread: a join that waits for the engine
 * must not turn into an ANR that gets the process killed in the background.
 *
 * Who may start it: the app (ACTION_START), the system for always-on VPN
 * (action android.net.VpnService), a sticky restart after the process was
 * killed (null intent), the watchdog alarm, a package update, boot and the
 * tile. The user's last choice is kept in the files directory ([Wanted]): a
 * restart reconnects only if the user did not press Disconnect.
 *
 * While the user wants the VPN, the supervisor keeps it up: if the native
 * session ends without a stop (the interface was lost), it builds a new
 * interface with backoff. No network failure, timeout or engine failure
 * closes the interface; the Rust session reconnects behind it, so traffic
 * waits instead of leaving around the tunnel. [guard] holds the interface
 * also while no Rust session does.
 *
 * Only [release] ends the VPN, for one of these: the user's Disconnect or
 * removal of the device, consent withdrawn in the system, and the server's
 * own refusal of this device. Rust supplies the last decision and the status
 * the shell keeps after shutdown.
 */
class AegisVpnService : VpnService() {
    private val alive = AtomicBoolean(false)
    private val busy = AtomicBoolean(false)
    private val control: ExecutorService = Executors.newSingleThreadExecutor { task ->
        Thread(task, "aegis-vpn-control").apply { isDaemon = true }
    }
    private var supervisor: Thread? = null
    private var underlying: Underlying? = null
    @Volatile
    private var lan = true

    /**
     * A second descriptor of the current interface, closed only when the VPN
     * ends. Android removes the interface, and with it the routes, when the
     * last descriptor closes. Control thread only.
     */
    private var guard: ParcelFileDescriptor? = null

    /** The last [rebuild] failed: the settings asked for are not in force. */
    @Volatile
    private var stale = false

    /** The network changed while the supervisor was waiting. */
    private val nudged = AtomicBoolean(false)

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(withLanguage(newBase))
    }

    override fun onCreate() {
        super.onCreate()
        DeviceKeystore.attach(this)
        active.set(this)
        alive.set(true)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        active.set(this)
        alive.set(true)
        // startForegroundService() requires this on every path, stop included.
        startForeground(NOTIFICATION_ID, notification(text("notification_connecting")))
        val action = intent?.action
        if (action == ACTION_STOP) {
            release()
            return START_NOT_STICKY
        }
        val origin = when {
            intent == null -> Origin.RESTART
            action == VpnService.SERVICE_INTERFACE -> Origin.ALWAYS_ON
            action == ACTION_RESTORE -> Origin.RESTART
            else -> Origin.APP
        }
        val lanExtra = intent?.takeIf { it.hasExtra(EXTRA_LAN) }?.getBooleanExtra(EXTRA_LAN, true)
        if (origin != Origin.RESTART) {
            // Recorded here, on the main thread, in the order the starts and
            // stops arrive: a Disconnect tapped right after Connect must win
            // even if the connect work has not run yet.
            Wanted.set(this, true)
        }
        control.execute { connect(origin, lanExtra) }
        return START_STICKY
    }

    override fun onRevoke() {
        // Another VPN took over, or the user turned AEGIS off in system settings.
        release()
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Swiping the app away from recents does not end the VPN.
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        alive.set(false)
        supervisor?.interrupt()
        supervisor = null
        underlying?.close()
        underlying = null
        if (active.get() === this) {
            active.set(null)
            trouble.set(null)
        }
        control.execute {
            AegisNative.nativeStop()
            dropGuard()
        }
        control.shutdown()
        super.onDestroy()
    }

    /** Null when the core gave no answer: that decides nothing. */
    private fun status(): Model? {
        val json = runCatching { AegisNative.nativeStatus(filesDir.absolutePath) }.getOrNull()
        return json?.let { readModel(it) }
    }

    /** The VPN ends and stays off until the user turns it on again. */
    private fun release() {
        Wanted.set(this, false)
        Watchdog.cancel(this)
        control.execute { shutdown() }
    }

    /** The user revoked the VPN, or another app's VPN owns the device. */
    private fun consentGone(): Boolean {
        return runCatching { VpnService.prepare(this) }.getOrNull() != null
    }

    private fun connect(origin: Origin, lanExtra: Boolean?) {
        val model = status()
        if (model != null && !model.enrolled) {
            release()
            return
        }
        if (!Wanted.get(this)) {
            // A restart after the user had disconnected, or a Disconnect that
            // arrived after this start.
            shutdown()
            return
        }
        // A restart has no extra: it keeps the stored LAN choice instead of
        // silently allowing the local network again.
        lan = lanExtra ?: model?.lan ?: lan
        val keep = model?.running == true && origin != Origin.APP
        // Already up in this process (an always-on or watchdog start while
        // connected): keep the session.
        if (!keep && !bringUp()) {
            return
        }
        Watchdog.schedule(this)
        startSupervisor()
        startUnderlying()
    }

    /**
     * One try to put the interface up. False when the VPN ended instead. A
     * try that only failed leaves the user's choice alone and the supervisor
     * repeats it.
     */
    private fun bringUp(): Boolean {
        val result = rebuild()
        stale = result != Rebuild.UP
        trouble.set(
            when {
                result == Rebuild.UP -> null
                guard != null -> Trouble.HELD
                else -> Trouble.OPEN
            },
        )
        if (endsVpn(result, result == Rebuild.FAILED && consentGone())) {
            release()
            return false
        }
        return true
    }

    /**
     * The new interface is established before the old session is stopped.
     * Android moves the routes to the new interface, so there is no moment
     * without a VPN in which an app's packet could leave on the plain network.
     */
    private fun rebuild(): Rebuild {
        busy.set(true)
        try {
            if (!AegisNative.nativePrepare(filesDir.absolutePath)) {
                return Rebuild.REFUSED
            }
            val spec = AegisNative.nativeTunnelSpec(lan)
            val tun = establish(spec) ?: return Rebuild.FAILED
            val previous = guard
            guard = runCatching { tun.dup() }.getOrNull()
            AegisNative.nativeStop()
            runCatching { previous?.close() }
            val fd = tun.detachFd()
            val started = AegisNative.nativeStart(fd, filesDir.absolutePath, lan) == 0
            return if (started) Rebuild.UP else Rebuild.FAILED
        } catch (_: RuntimeException) {
            return Rebuild.FAILED
        } finally {
            busy.set(false)
        }
    }

    private fun dropGuard() {
        runCatching { guard?.close() }
        guard = null
    }

    private fun shutdown() {
        AegisNative.nativeStop()
        dropGuard()
        stale = false
        trouble.set(null)
        stopForeground(STOP_FOREGROUND_REMOVE)
        val model = status()
        if (model != null && !model.retryAllowed) {
            getSystemService(NotificationManager::class.java).notify(
                NOTIFICATION_ID, notification(text("status_${model.code}"), false),
            )
        }
        stopSelf()
    }

    private fun startSupervisor() {
        if (supervisor?.isAlive == true) {
            return
        }
        supervisor = Thread({ supervise() }, "aegis-vpn-supervisor").apply {
            isDaemon = true
            start()
        }
    }

    private fun supervise() {
        var said = ""
        val plan = RetryPlan()
        while (alive.get()) {
            val model = status()
            if (model != null && !model.retryAllowed && !busy.get()) {
                // The server refused this device. Nothing else ends it here.
                release()
                return
            }
            if (!busy.get() && Wanted.get(this)) {
                if (needsInterface(model)) {
                    if (nudged.getAndSet(false)) {
                        plan.wake()
                    }
                    if (plan.due(SystemClock.elapsedRealtime())) {
                        control.execute { repair() }
                    }
                } else {
                    nudged.set(false)
                    plan.running(model?.phase == "protected")
                }
            }
            val title = title(model)
            if (title != said) {
                said = title
                runCatching {
                    getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(title))
                }
            }
            try {
                Thread.sleep(1_000L)
            } catch (_: InterruptedException) {
                return
            }
        }
    }

    /** No session runs, or the running one has settings the user changed. */
    private fun needsInterface(model: Model?): Boolean {
        return model != null && (!model.running || stale)
    }

    /** The session ended without a stop, or the last try failed: try again. */
    private fun repair() {
        // Asked again here: an earlier try in this queue may have succeeded.
        val model = status() ?: return
        if (!alive.get() || !Wanted.get(this) || !needsInterface(model)) {
            return
        }
        if (!model.enrolled) {
            release()
            return
        }
        // The user may have changed it while the service was waiting.
        lan = model.lan
        bringUp()
    }

    private fun title(model: Model?): String {
        val trouble = trouble.get()
        return when {
            model == null -> text("notification_reconnecting")
            !model.running && trouble == Trouble.OPEN -> text("notification_open")
            !model.running && trouble == Trouble.HELD -> text("notification_held")
            model.running && model.phase == "error" -> text("notification_held")
            model.renew == "expiring_soon" -> text("certificate_renew_hint")
            model.running && model.phase == "protected" -> text("notification_protected")
            model.running && model.code == "reconnecting" -> text("notification_reconnecting")
            model.running -> text("notification_connecting")
            else -> text("notification_reconnecting")
        }
    }

    /** Called on the network thread: whatever waits for the relay goes now. */
    private fun networkChanged() {
        nudged.set(true)
        runCatching { AegisNative.nativeReconnect() }
    }

    private fun startUnderlying() {
        if (underlying != null) {
            return
        }
        underlying = runCatching { Underlying(this) }.getOrNull()
    }

    private fun establish(spec: String): ParcelFileDescriptor? {
        val builder = Builder()
        builder.setSession("Frivane")
        builder.setBlocking(false)
        builder.setMtu(1280)
        // A VPN is metered by default from Android 10. Inherit the real
        // network's state, so other apps do not treat Wi-Fi as metered.
        builder.setMetered(false)
        builder.setConfigureIntent(
            PendingIntent.getActivity(
                this,
                3,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE,
            ),
        )
        var routes = 0
        try {
            for (line in spec.lineSequence()) {
                if (line.isBlank()) {
                    continue
                }
                val parts = line.split(' ')
                when (parts.firstOrNull()) {
                    "mtu" -> builder.setMtu(parts[1].toInt())
                    "addr" -> builder.addAddress(parts[1], parts[2].toInt())
                    "dns" -> builder.addDnsServer(parts[1])
                    "route" -> {
                        builder.addRoute(parts[1], parts[2].toInt())
                        routes += 1
                    }
                    else -> return null
                }
            }
        } catch (_: RuntimeException) {
            return null
        }
        if (routes == 0) {
            return null
        }
        return try {
            applyExcludedApps(this, builder)
            builder.establish()
        } catch (_: Exception) {
            null
        }
    }

    private fun resource(type: String, name: String): Int {
        return resources.getIdentifier(name, type, packageName)
    }

    private fun text(name: String): String {
        val id = resource("string", name)
        return if (id == 0) name else getString(id)
    }

    private fun notification(title: String, ongoing: Boolean = true): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        if (manager.getNotificationChannel(CHANNEL_ID) == null) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, text("notification_channel"), NotificationManager.IMPORTANCE_LOW),
            )
        }
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stop = PendingIntent.getService(
            this,
            1,
            Intent(this, AegisVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val icon = resource("drawable", "ic_stat_aegis")
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(icon)
            .setContentTitle(title)
            .setStyle(Notification.BigTextStyle().bigText(title))
            .setContentIntent(open)
            .setOngoing(ongoing)
            .setOnlyAlertOnce(true)
            .addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, icon),
                    text("notification_action_disconnect"),
                    stop,
                ).build(),
            )
            .build()
    }

    /**
     * Follows the device's own best network (not the VPN). When it changes,
     * or comes back after it was lost, the VPN reports it as its underlying
     * network and the engine reconnects at once instead of waiting for the
     * old relay connection to time out or for the end of a backoff.
     *
     * Before Android 12 there is no callback for the best network, only one
     * for every network. There a new network ends the backoff of a session
     * that has no relay, and a connected session is left alone.
     */
    private class Underlying(private val service: AegisVpnService) : ConnectivityManager.NetworkCallback() {
        private val thread = HandlerThread("aegis-vpn-network").apply { start() }
        private val handler = Handler(thread.looper)
        private val manager = service.getSystemService(ConnectivityManager::class.java)
        private val follows = Build.VERSION.SDK_INT >= 31
        private var current: Network? = null
        private var missing = false
        private var lastBounce = 0L
        private val bounce = Runnable {
            lastBounce = SystemClock.elapsedRealtime()
            service.networkChanged()
        }

        init {
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            if (Build.VERSION.SDK_INT >= 31) {
                manager.registerBestMatchingNetworkCallback(request, this, handler)
            } else {
                manager.registerNetworkCallback(request, this, handler)
            }
        }

        override fun onAvailable(network: Network) {
            if (!follows) {
                if (service.status()?.phase == "error" || trouble.get() != null) {
                    bounceSoon()
                }
                return
            }
            val previous = current
            current = network
            runCatching { service.setUnderlyingNetworks(arrayOf(network)) }
            if (missing || (previous != null && previous != network)) {
                missing = false
                bounceSoon()
            }
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            if (network == current) {
                AegisNative.nativeNetwork(
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET),
                )
            }
        }

        override fun onLost(network: Network) {
            if (follows && network == current) {
                current = null
                AegisNative.nativeNetwork(false, false, false)
                missing = true
                // Follow the system default until a new best network appears.
                runCatching { service.setUnderlyingNetworks(null) }
            }
        }

        /** At most one reconnect in three seconds, and never a lost one. */
        private fun bounceSoon() {
            val rest = lastBounce + 3_000L - SystemClock.elapsedRealtime()
            handler.removeCallbacks(bounce)
            handler.postDelayed(bounce, if (lastBounce == 0L) 0L else rest.coerceIn(0L, 3_000L))
        }

        fun close() {
            runCatching { manager.unregisterNetworkCallback(this) }
            thread.quitSafely()
            AegisNative.nativeNetwork(false, false, false)
        }
    }

    private enum class Origin { APP, ALWAYS_ON, RESTART }

    companion object {
        const val ACTION_START = "org.aegis.android.START"
        const val ACTION_STOP = "org.aegis.android.STOP"
        const val ACTION_RESTORE = "org.aegis.android.RESTORE"
        const val EXTRA_LAN = "lan"
        private const val CHANNEL_ID = "aegis"
        private const val NOTIFICATION_ID = 91
        private val active = AtomicReference<AegisVpnService?>(null)
        private val trouble = AtomicReference<Trouble?>(null)

        @JvmStatic
        fun protectFd(fd: Int): Boolean = active.get()?.protect(fd) == true

        /** The user wants the VPN, no session runs and the service retries. */
        internal fun trouble(): Trouble? = trouble.get()

        /** The service object exists in this process. */
        fun present(): Boolean = active.get() != null

        fun start(context: Context, lan: Boolean) {
            val intent = Intent(context, AegisVpnService::class.java)
                .setAction(ACTION_START)
                .putExtra(EXTRA_LAN, lan)
            context.startForegroundService(intent)
        }

        /** Apply saved per-app settings, retaining the core's LAN choice. */
        fun reconfigure(context: Context) {
            val intent = Intent(context, AegisVpnService::class.java).setAction(ACTION_START)
            context.startForegroundService(intent)
        }

        /** A restart that keeps the stored LAN choice (watchdog, package update). */
        fun restore(context: Context) {
            val intent = Intent(context, AegisVpnService::class.java).setAction(ACTION_RESTORE)
            context.startForegroundService(intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, AegisVpnService::class.java).setAction(ACTION_STOP)
            context.startForegroundService(intent)
        }
    }
}
