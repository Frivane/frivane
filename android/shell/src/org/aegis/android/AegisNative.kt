package org.aegis.android

object AegisNative {
    init {
        System.loadLibrary("aegis_android_jni")
    }

    external fun nativeImportFleetEnvelope(root: String, input: ByteArray): String

    external fun nativeSplitView(root: String, inventory: ByteArray): String

    external fun nativeSetExcludedApps(root: String, inventory: ByteArray, selected: ByteArray): String

    external fun nativeExcludedApps(root: String, inventory: ByteArray): String

    external fun nativeTunnelSpec(lan: Boolean): String

    external fun nativeImportInvite(bytes: ByteArray, root: String): String

    external fun nativeImportLink(bytes: ByteArray, root: String): String

    external fun nativePreviewLink(bytes: ByteArray, root: String): String

    external fun nativeImportQr(pixels: ByteArray, width: Int, height: Int, root: String): String

    external fun nativePrepare(root: String): Boolean

    external fun nativeStart(fd: Int, root: String, lan: Boolean): Int

    external fun nativeStop(): Int

    external fun nativeReconnect(): Int

    external fun nativeNetwork(wifi: Boolean, mobile: Boolean, ethernet: Boolean)
    external fun nativeRunChecks(root: String, lang: String, link: ByteArray): String

    external fun nativeStatus(root: String): String

    external fun nativeSetLan(root: String, lan: Boolean): Int

    external fun nativeSetTransport(root: String, mode: String): Int

    external fun nativeSetAutostart(root: String, enabled: Boolean)

    external fun nativeSetLanguage(root: String, language: String)

    external fun nativeDeleteDevice(root: String): String

    external fun nativeDiagnostics(root: String): String

    external fun nativeOwnView(root: String, lang: String): String

    external fun nativeOwnSubmit(
        root: String,
        lang: String,
        intent: String,
        host: ByteArray,
        port: ByteArray,
        user: ByteArray,
        auth: String,
        password: ByteArray,
        key: ByteArray,
        passphrase: ByteArray,
        serverX86: ByteArray,
        serverAarch64: ByteArray,
        verifyKey: ByteArray,
    ): String

    external fun nativeOwnAccept(accept: Boolean): String

    external fun nativeOwnChoose(choice: Int): String

    external fun nativeOwnCancel(): String

    external fun nativeOwnArm(root: String, lang: String): String

    external fun nativeOwnDisarm(): String

    external fun nativeOwnPrepare(root: String, lang: String, intent: String): String

    external fun nativeOwnPreview(root: String, lang: String, mode: String): String

    external fun nativeOwnText(lang: String, code: String): String
}
