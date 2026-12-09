package org.aegis.android

import android.content.Context
import android.content.pm.ApplicationInfo
import android.net.VpnService
import org.json.JSONArray
import org.json.JSONObject

/** PackageManager facts only. Eligibility and saved preferences belong to Rust. */
private data class AppInventory(val bytes: ByteArray, val labels: Map<String, String>)

internal data class SplitApp(
    val name: String,
    val label: String,
    val eligible: Boolean,
    val selected: Boolean,
    val suggested: Boolean,
)

private fun installedApps(context: Context, includeLabels: Boolean = false): AppInventory {
    val apps = context.packageManager.getInstalledApplications(0)
    val facts = JSONArray()
    val labels = mutableMapOf<String, String>()
    for (app in apps) {
        facts.put(JSONObject().apply {
            put("package", app.packageName)
            put("uid", app.uid)
            put("system", app.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0)
        })
        if (includeLabels) {
            labels[app.packageName] = runCatching { app.loadLabel(context.packageManager).toString() }
                .getOrDefault(app.packageName)
        }
    }
    return AppInventory(facts.toString().toByteArray(Charsets.UTF_8), labels)
}

private fun splitReply(text: String): JSONObject {
    val reply = JSONObject(text)
    check(reply.getBoolean("ok")) { "split_unavailable" }
    return reply
}

internal fun readSplitApps(context: Context): List<SplitApp> {
    val inventory = installedApps(context, includeLabels = true)
    val apps = splitReply(AegisNative.nativeSplitView(context.filesDir.absolutePath, inventory.bytes))
        .getJSONArray("value")
    return List(apps.length()) { index ->
        val app = apps.getJSONObject(index)
        val name = app.getString("package")
        SplitApp(name, inventory.labels[name] ?: name, app.getBoolean("eligible"),
            app.getBoolean("selected"), app.getBoolean("suggested"))
    }.sortedBy { it.label.lowercase() }
}

internal fun saveSplitApps(context: Context, selected: Set<String>) {
    // Refresh installed metadata at commit time, including shared/system UIDs.
    val inventory = installedApps(context)
    splitReply(AegisNative.nativeSetExcludedApps(context.filesDir.absolutePath,
        inventory.bytes, JSONArray(selected.toList()).toString().toByteArray(Charsets.UTF_8)))
    // Request the rebuild in the I/O operation itself: screen recreation must
    // not cancel the UI continuation between a successful save and its apply.
    if (Wanted.get(context)) AegisVpnService.reconfigure(context)
}

internal fun applyExcludedApps(context: Context, builder: VpnService.Builder) {
    val inventory = installedApps(context)
    val names = splitReply(AegisNative.nativeExcludedApps(context.filesDir.absolutePath, inventory.bytes))
        .getJSONArray("value")
    for (index in 0 until names.length()) {
        val name = names.getString(index)
        // If a package disappears after the snapshot, abort this rebuild.
        // Never silently install an interface with a different policy.
        builder.addDisallowedApplication(name)
    }
}
