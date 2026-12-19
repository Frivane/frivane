package org.aegis.android

import android.Manifest
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.system.ErrnoException
import android.system.Os
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.util.Locale
import java.util.zip.GZIPInputStream
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

class MainActivity : ComponentActivity() {
    private var model by mutableStateOf(Model())
    private var settings by mutableStateOf(false)
    private var fleetEnvelope by mutableStateOf(false)
    private var splitTunnel by mutableStateOf(false)
    private var scanner by mutableStateOf(false)
    private var ownOpen by mutableStateOf(false)
    private var own by mutableStateOf(OwnView())
    private var importedKey by mutableStateOf("")
    private var batteryFree by mutableStateOf(true)
    private var invite by mutableStateOf<InviteRequest?>(null)
    private var pendingLog: String? = null
    private val alive = AtomicBoolean(true)
    private val visible = AtomicBoolean(true)
    private val busy = AtomicBoolean(false)
    private val hasCamera by lazy {
        packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)
    }

    private val openFile = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) {
            return@registerForActivityResult
        }
        contentResolver.openInputStream(uri)?.use { stream ->
            val bytes = readCapped(stream)
            if (bytes.isNotEmpty()) {
                import(bytes, link = false)
            }
        }
    }

    private val openKey = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) {
            return@registerForActivityResult
        }
        thread(name = "aegis-own-key") {
            val bytes = contentResolver.openInputStream(uri)?.use { readKey(it) } ?: return@thread
            if (bytes.isEmpty() || bytes.size > 256 * 1024 || bytes.any { it == 0.toByte() }) {
                bytes.fill(0)
                return@thread
            }
            val text = runCatching { bytes.toString(Charsets.UTF_8) }.getOrDefault("")
            bytes.fill(0)
            if (text.isEmpty()) {
                return@thread
            }
            runOnUiThread { importedKey = text }
        }
    }

    private val saveLog = registerForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        val body = pendingLog
        pendingLog = null
        if (uri == null || body == null) {
            return@registerForActivityResult
        }
        contentResolver.openOutputStream(uri)?.use { stream ->
            stream.write(body.toByteArray())
        }
    }

    private val vpnConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == RESULT_OK) {
            AegisVpnService.start(this, model.lan)
        }
    }

    private val cameraPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) {
            scanner = true
        }
    }

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(withLanguage(newBase))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        DeviceKeystore.attach(this)
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }
        privateDir()
        applyOwnPreview(intent)
        setContent { Shell() }
        thread(name = "aegis-status", isDaemon = true) {
            val first = runCatching { parseModel(AegisNative.nativeStatus(filesDir.absolutePath)) }.getOrNull()
            if (first != null) {
                // The user left the VPN on, but its process was killed and the
                // service did not come back. Bring it back now instead of
                // showing a state that is no longer true.
                if (first.enrolled && !first.running && Wanted.get(this) &&
                    !AegisVpnService.present() && VpnService.prepare(this) == null
                ) {
                    runCatching { AegisVpnService.restore(this) }
                }
                runOnUiThread {
                    model = shown(first, AegisVpnService.trouble())
                    if (takeTileRequest(intent) && first.enrolled) {
                        askVpn()
                    }
                }
            }
            offerInvite(intent)
            while (alive.get()) {
                if (!visible.get()) {
                    // Nothing to draw: do not wake the main thread 2.5 times a
                    // second in the background. The service keeps its own state.
                    Thread.sleep(400)
                    continue
                }
                val next = runCatching { parseModel(AegisNative.nativeStatus(filesDir.absolutePath)) }.getOrNull()
                    ?.let { shown(it, AegisVpnService.trouble()) }
                val ownNext = runCatching {
                    parseOwn(AegisNative.nativeOwnView(filesDir.absolutePath, language()))
                }.getOrNull()
                if (next != null || ownNext != null) {
                    runOnUiThread {
                        if (next != null) {
                            model = next
                        }
                        if (ownNext != null) {
                            val finished = ownOpen && own.phase != "done" && ownNext.phase == "done"
                            own = ownNext
                            if (finished) {
                                ownOpen = false
                                if (model.enrolled && !model.running) {
                                    askVpn()
                                }
                            }
                        }
                    }
                }
                Thread.sleep(400)
            }
        }
    }

    override fun onStart() {
        super.onStart()
        visible.set(true)
    }

    override fun onResume() {
        super.onResume()
        batteryFree = batteryFree()
    }

    override fun onStop() {
        visible.set(false)
        super.onStop()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (invite != null && invitedLink(intent) != null) {
            // The user is answering another invitation. It must not change
            // under the finger.
            return
        }
        setIntent(intent)
        if (takeTileRequest(intent) && model.enrolled) {
            askVpn()
        }
        thread(name = "aegis-invite") { offerInvite(intent) }
    }

    override fun onDestroy() {
        alive.set(false)
        super.onDestroy()
    }

    @Composable
    private fun Shell() {
        val text: (String) -> String = { name ->
            val id = resources.getIdentifier(name, "string", packageName)
            if (id == 0) name else getString(id)
        }
        CompositionLocalProvider(LocalText provides text) {
        AegisTheme {
            BackHandler(invite != null || scanner || settings || ownOpen || splitTunnel || fleetEnvelope) {
                when {
                    invite != null -> answerInvite(false)
                    fleetEnvelope -> fleetEnvelope = false
                    scanner -> scanner = false
                    splitTunnel -> splitTunnel = false
                    settings -> settings = false
                    own.phase == "progress" || own.phase == "confirm" || own.busy ->
                        own = parseOwn(AegisNative.nativeOwnCancel())
                    else -> ownOpen = false
                }
            }
            Box(
                Modifier
                    .fillMaxSize()
                    .windowInsetsPadding(WindowInsets.safeDrawing),
            ) {
                val asked = invite
                when {
                    asked != null -> InviteConfirmScreen(asked) { accept -> answerInvite(accept) }
                    scanner -> QrScanScreen(
                        onFrame = { pixels, width, height -> onQr(pixels, width, height) },
                        onClose = { scanner = false },
                    )
                    fleetEnvelope -> FleetEnvelopeScreen(onBack = { fleetEnvelope = false })
                    splitTunnel -> SplitTunnelScreen(
                        onBack = { splitTunnel = false },
                        onSaved = { splitTunnel = false },
                    )
                    settings -> SettingsScreen(
                        model = model,
                        version = versionName(),
                        onBack = { settings = false },
                        onSplitTunnel = { splitTunnel = true },
                        onFleetEnvelope = { fleetEnvelope = true },
                        onLan = { enabled -> setLan(enabled) },
                        onTransport = { mode -> setTransport(mode) },
                        onAutostart = { enabled ->
                            AegisNative.nativeSetAutostart(filesDir.absolutePath, enabled)
                            model = model.copy(autostart = enabled)
                        },
                        onLanguage = { language ->
                            AegisNative.nativeSetLanguage(filesDir.absolutePath, language)
                            recreate()
                        },
                        onAlwaysOn = {
                            startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                        },
                        batteryFree = batteryFree,
                        onAllowBackground = { allowBackground() },
                        onBatterySettings = { batterySettings() },
                        onDiagnostics = { saveDiagnostics() },
                        onDelete = { deleteDevice() },
                        ownServer = own.installed,
                        ownRemoveArmed = own.removeArmed,
                        onOwnUpdate = { openOwn("update") },
                        onOwnInvite = { openOwn("invite") },
                        onOwnRemove = {
                            own = parseOwn(AegisNative.nativeOwnArm(filesDir.absolutePath, language()))
                        },
                        onOwnConfirmRemove = { openOwn("remove") },
                        onOwnDismissRemove = { own = parseOwn(AegisNative.nativeOwnDisarm()) },
                    )
                    ownOpen -> OwnServerScreen(
                        own = own,
                        importedKey = importedKey,
                        onImported = { importedKey = "" },
                        onSubmit = { host, port, user, auth, password, key, passphrase ->
                            submitOwn(host, port, user, auth, password, key, passphrase)
                        },
                        onCancel = {
                            if (own.phase == "progress" || own.phase == "confirm" || own.busy) {
                                own = parseOwn(AegisNative.nativeOwnCancel())
                            } else {
                                ownOpen = false
                            }
                        },
                        onAccept = { accept ->
                            own = parseOwn(AegisNative.nativeOwnAccept(accept))
                        },
                        onChoose = { choice ->
                            own = parseOwn(AegisNative.nativeOwnChoose(choice))
                        },
                        onKeyFile = { openKey.launch(arrayOf("*/*")) },
                    )
                    model.screen == "enrolling" -> EnrollScreen(
                        model = model,
                        camera = hasCamera,
                        onPaste = { paste() },
                        onScan = { scan() },
                        onFile = { openFile.launch(arrayOf("*/*")) },
                    )
                    model.screen == "home" -> HomeScreen(
                        model = model,
                        onShare = { saveDiagnostics() },
                        onToggle = { toggle() },
                        onSettings = { settings = true },
                        backgroundHint = model.enrolled && !batteryFree,
                        onAllowBackground = { allowBackground() },
                    )
                    else -> WelcomeScreen(
                        model = model,
                        camera = hasCamera,
                        onPaste = { paste() },
                        onScan = { scan() },
                        onFile = { openFile.launch(arrayOf("*/*")) },
                        onOwn = { openOwn("install") },
                    )
                }
            }
        }
        }
    }

    private fun onQr(pixels: ByteArray, width: Int, height: Int) {
        if (!busy.compareAndSet(false, true)) {
            return
        }
        thread(name = "aegis-qr") {
            val parsed = runCatching {
                parseModel(AegisNative.nativeImportQr(pixels, width, height, filesDir.absolutePath))
            }.getOrNull()
            runOnUiThread {
                busy.set(false)
                if (parsed != null && parsed.code != "qr_unreadable") {
                    scanner = false
                    model = parsed
                    if (parsed.code == "enrolled") {
                        askVpn()
                    }
                }
            }
        }
    }

    private fun paste() {
        val clip = getSystemService(ClipboardManager::class.java).primaryClip ?: return
        if (clip.itemCount == 0) {
            return
        }
        val text = clip.getItemAt(0).coerceToText(this)?.toString() ?: return
        if (text.length > 384 * 1024) {
            return
        }
        import(text.encodeToByteArray(), link = true)
    }

    private fun scan() {
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            scanner = true
        } else {
            cameraPermission.launch(Manifest.permission.CAMERA)
        }
    }

    private fun import(bytes: ByteArray, link: Boolean, connect: Boolean = true) {
        thread(name = "aegis-import") {
            val parsed = runCatching {
                val json = if (link) {
                    AegisNative.nativeImportLink(bytes, filesDir.absolutePath)
                } else {
                    AegisNative.nativeImportInvite(bytes, filesDir.absolutePath)
                }
                parseModel(json)
            }.getOrNull()
            bytes.fill(0)
            if (parsed == null) {
                return@thread
            }
            runOnUiThread {
                model = parsed
                if (connect && parsed.code == "enrolled") {
                    askVpn()
                }
            }
        }
    }

    private fun toggle() {
        if (model.running || model.phase == "protected" || model.phase == "connecting") {
            AegisVpnService.stop(this)
            return
        }
        if (model.enrolled) {
            askVpn()
        }
    }

    private fun askVpn() {
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            vpnConsent.launch(prepare)
        } else {
            AegisVpnService.start(this, model.lan)
        }
    }

    /** Left out of battery optimization ("Unrestricted" on Samsung). */
    private fun batteryFree(): Boolean {
        return runCatching {
            getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName)
        }.getOrDefault(true)
    }

    /**
     * The system dialog that leaves AEGIS out of battery optimization. A
     * vendor build without it gets the list of optimized apps instead.
     */
    private fun allowBackground() {
        val ask = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName"))
        val opened = runCatching { startActivity(ask) }.isSuccess
        if (!opened) {
            runCatching { startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
        }
    }

    /** App info, where Samsung keeps Battery → Unrestricted. */
    private fun batterySettings() {
        val details = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName"))
        runCatching { startActivity(details) }
    }

    private fun setLan(enabled: Boolean) {
        val restart = AegisNative.nativeSetLan(filesDir.absolutePath, enabled) == 1
        model = model.copy(lan = enabled)
        if (restart) {
            AegisVpnService.start(this, enabled)
        }
    }

    private fun setTransport(mode: String) {
        val restart = AegisNative.nativeSetTransport(filesDir.absolutePath, mode) == 1
        model = model.copy(transport = mode)
        if (restart) {
            askVpn()
        }
    }

    private fun saveDiagnostics() {
        pendingLog = runCatching { AegisNative.nativeDiagnostics(filesDir.absolutePath) }.getOrNull()
        saveLog.launch("Frivane-diagnostic.txt")
    }

    private fun deleteDevice() {
        AegisVpnService.stop(this)
        val parsed = runCatching {
            parseModel(AegisNative.nativeDeleteDevice(filesDir.absolutePath))
        }.getOrNull() ?: Model()
        settings = false
        model = parsed
    }

    /**
     * An invitation link that another app or a web page opened. It is shown
     * and waits for the user; nothing is enrolled and no VPN is asked for
     * here. Call it off the main thread.
     */
    private fun offerInvite(source: Intent?) {
        val link = invitedLink(source) ?: return
        val json = runCatching { AegisNative.nativePreviewLink(link, filesDir.absolutePath) }.getOrNull()
        val request = json?.let { readInvite(it, link) }
        if (request == null) {
            link.fill(0)
        }
        runOnUiThread {
            when {
                request == null -> {
                    setIntent(plainIntent())
                    json?.let { readModel(it) }?.let { model = it }
                }
                // Two links at once: the first one shown stays.
                invite == null -> invite = request
                else -> request.link.fill(0)
            }
        }
    }

    private fun answerInvite(accept: Boolean) {
        val request = invite ?: return
        invite = null
        setIntent(plainIntent())
        if (!accept) {
            request.link.fill(0)
            return
        }
        // The user accepted the server, not the VPN: Connect is a separate tap.
        import(request.link, link = true, connect = false)
    }

    /** Forgets the link or the tile's request: a recreated screen must not repeat it. */
    private fun plainIntent(): Intent {
        return Intent(Intent.ACTION_MAIN).setClass(this, MainActivity::class.java)
    }

    private fun takeTileRequest(source: Intent?): Boolean {
        if (!isTileRequest(source)) {
            return false
        }
        setIntent(plainIntent())
        return true
    }

    private fun versionName(): String {
        return try {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(packageName, 0).versionName ?: "0.1.0-r1"
        } catch (_: Exception) {
            "0.1.0-r1"
        }
    }

    private fun privateDir() {
        try {
            Os.chmod(filesDir.absolutePath, 448)
        } catch (_: ErrnoException) {
        }
    }

    private fun language(): String {
        val code = resources.configuration.locales[0].language
        return when (code) {
            "en", "es" -> code
            else -> "ru"
        }
    }

    private fun applyOwnPreview(source: Intent?) {
        val mode = source?.getStringExtra("own_preview") ?: return
        if (mode.isEmpty()) {
            return
        }
        val view = runCatching {
            parseOwn(AegisNative.nativeOwnPreview(filesDir.absolutePath, language(), mode))
        }.getOrNull() ?: return
        own = view
        val showSettings = mode == "settings" || mode == "remove"
        settings = showSettings
        ownOpen = !showSettings
    }

    private fun openOwn(intentName: String) {
        own = parseOwn(AegisNative.nativeOwnPrepare(filesDir.absolutePath, language(), intentName))
        settings = false
        ownOpen = true
    }

    private fun submitOwn(
        host: String,
        port: String,
        user: String,
        auth: String,
        password: String,
        key: String,
        passphrase: String,
    ) {
        val intentName = own.intent
        thread(name = "aegis-own-submit") {
            // Assets stay compressed in the APK. Decompression is in memory:
            // the bytes passed to the core are not written to the app's files.
            val serverX86 = readGzipAsset("own/x86_64.aegispack", 80 * 1024 * 1024)
            val serverArm = readGzipAsset("own/aarch64.aegispack", 80 * 1024 * 1024)
            val verify = readAsset("own/verify.pub")
            val hostBytes = host.encodeToByteArray()
            val portBytes = port.encodeToByteArray()
            val userBytes = user.encodeToByteArray()
            val passwordBytes = password.encodeToByteArray()
            val keyBytes = key.encodeToByteArray()
            val phraseBytes = passphrase.encodeToByteArray()
            val json = runCatching {
                AegisNative.nativeOwnSubmit(
                    filesDir.absolutePath,
                    language(),
                    intentName,
                    hostBytes,
                    portBytes,
                    userBytes,
                    auth,
                    passwordBytes,
                    keyBytes,
                    phraseBytes,
                    serverX86,
                    serverArm,
                    verify,
                )
            }.getOrDefault("{\"phase\":\"failed\",\"code\":\"internal\"}")
            hostBytes.fill(0)
            portBytes.fill(0)
            userBytes.fill(0)
            passwordBytes.fill(0)
            keyBytes.fill(0)
            phraseBytes.fill(0)
            serverX86.fill(0)
            serverArm.fill(0)
            verify.fill(0)
            runOnUiThread { own = parseOwn(json) }
        }
    }

    private fun readAsset(name: String): ByteArray {
        return try {
            assets.open(name).use { stream -> stream.readBytes() }
        } catch (_: Exception) {
            ByteArray(0)
        }
    }

    private fun readGzipAsset(name: String, limit: Int): ByteArray {
        return try {
            GZIPInputStream(assets.open(name)).use { stream ->
                val out = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                var total = 0
                while (true) {
                    val n = stream.read(buffer)
                    if (n < 0) {
                        break
                    }
                    total += n
                    if (total > limit) {
                        buffer.fill(0)
                        return ByteArray(0)
                    }
                    out.write(buffer, 0, n)
                }
                buffer.fill(0)
                out.toByteArray()
            }
        } catch (_: Exception) {
            ByteArray(0)
        }
    }

    private fun readKey(stream: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val n = stream.read(buffer)
            if (n < 0) {
                break
            }
            total += n
            if (total > 256 * 1024) {
                buffer.fill(0)
                return ByteArray(0)
            }
            out.write(buffer, 0, n)
            buffer.fill(0)
        }
        return out.toByteArray()
    }

    private fun readCapped(stream: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val n = stream.read(buffer)
            if (n < 0) {
                break
            }
            total += n
            if (total > 384 * 1024) {
                return ByteArray(0)
            }
            out.write(buffer, 0, n)
        }
        return out.toByteArray()
    }
}

internal fun withLanguage(base: Context): Context {
    val file = File(base.filesDir, "language")
    if (!file.isFile) {
        return base
    }
    val code = file.readText().trim()
    if (code != "ru" && code != "en" && code != "es") {
        return base
    }
    val config = Configuration(base.resources.configuration)
    config.setLocale(Locale.forLanguageTag(code))
    return base.createConfigurationContext(config)
}
