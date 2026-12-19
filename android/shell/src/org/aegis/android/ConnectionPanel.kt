package org.aegis.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.background
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

@Composable
internal fun ConnectionPanel(model: Model, onShare: () -> Unit) {
    val context = LocalContext.current
    val palette = LocalPalette.current
    val text = LocalText.current
    val locale = LocalConfiguration.current.locales[0].language
    val panel = remember(model.connectionPanel, locale) {
        if (model.connectionPanel.isEmpty()) null else JSONObject(model.connectionPanel).let {
            it.optJSONObject(locale) ?: it.getJSONObject("ru")
        }
    } ?: return
    var expanded by remember { mutableStateOf(false) }
    var result by remember(locale) { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    Column(Modifier.fillMaxWidth().background(palette.surface, RoundedCornerShape(20.dp)).padding(18.dp)) {
        Text(panel.getString(if (expanded) "details" else "summary"), color = palette.text, fontSize = 15.sp)
        TextButton(onClick = { expanded = !expanded }) {
            Text(panel.getString(if (expanded) "collapse" else "expand"), color = palette.text)
        }
        TextButton(enabled = !busy, onClick = {
            busy = true
            scope.launch {
                try {
                    result = withContext(Dispatchers.IO) {
                        AegisNative.nativeRunChecks(context.filesDir.absolutePath, locale, linkProperties(context))
                    }
                } finally {
                    busy = false
                }
            }
        }) { Text(panel.getString("run") + if (busy) "…" else "", color = palette.text) }
        if (result.isNotEmpty()) {
            Text(result, color = palette.muted, fontSize = 14.sp)
            TextButton(onClick = onShare) { Text(text("diagnostics_action"), color = palette.text) }
        }
    }
    Spacer(Modifier.height(12.dp))
}

// Bind platform facts only. Rust checks the routes and discards these inputs.
private fun linkProperties(context: android.content.Context): ByteArray = runCatching {
    val manager = context.getSystemService(android.net.ConnectivityManager::class.java)
    val network = manager.activeNetwork ?: return byteArrayOf()
    val caps = manager.getNetworkCapabilities(network) ?: return byteArrayOf()
    val link = manager.getLinkProperties(network) ?: return byteArrayOf()
    JSONObject()
        .put("vpn", caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN))
        .put("addresses", org.json.JSONArray(link.linkAddresses.map { it.address.hostAddress }))
        .put("dns", org.json.JSONArray(link.dnsServers.map { it.hostAddress }))
        .put("routes", org.json.JSONArray(link.routes.map { it.destination.toString() }))
        .toString().toByteArray()
}.getOrDefault(byteArrayOf())
