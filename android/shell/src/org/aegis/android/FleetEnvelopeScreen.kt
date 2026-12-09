package org.aegis.android

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

@Composable
fun FleetEnvelopeScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val palette = LocalPalette.current
    val text = LocalText.current
    val scope = rememberCoroutineScope()
    var input by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf("") }
    // Transport cap only. Rust enforces the envelope's canonical size and format.
    val cap = 140 * 1024
    fun submit(read: () -> ByteArray) {
        busy = true
        result = ""
        scope.launch {
            result = withContext(Dispatchers.IO) {
                runCatching {
                    val bytes = read()
                    try {
                        JSONObject(AegisNative.nativeImportFleetEnvelope(context.filesDir.absolutePath, bytes))
                            .getString("code")
                    } finally {
                        bytes.fill(0)
                    }
                }.getOrDefault("fleet_rejected")
            }
            busy = false
            if (result == "fleet_imported") input = ""
        }
    }
    val openFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null && !busy) submit {
            context.contentResolver.openInputStream(uri)?.use { stream ->
                // No filename, URI or document body is retained or logged.
                val bytes = readFleetBytes(stream, cap)
                check(bytes.size <= cap)
                bytes
            } ?: error("unreadable")
        }
    }
    BackHandler { if (!busy) onBack() }
    Column(Modifier.fillMaxSize().background(palette.bg).imePadding()
        .verticalScroll(rememberScrollState()).padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        TextButton(onClick = onBack, enabled = !busy) { Text(text("cd_back")) }
        Text(text("fleet_title"), color = palette.text, fontSize = 22.sp)
        Text(text("fleet_body"), color = palette.muted, fontSize = 15.sp)
        OutlinedTextField(
            value = input,
            onValueChange = { if (it.length <= cap) input = it },
            label = { Text(text("fleet_input")) },
            enabled = !busy,
            minLines = 6,
            modifier = Modifier.fillMaxWidth(),
        )
        TextButton(onClick = {
            val snapshot = input
            submit { snapshot.encodeToByteArray() }
        }, enabled = !busy && input.isNotBlank()) { Text(text("fleet_apply")) }
        TextButton(onClick = { openFile.launch(arrayOf("text/*", "application/octet-stream", "application/json")) },
            enabled = !busy) { Text(text("fleet_file")) }
        if (busy) Text(text("fleet_loading"), color = palette.muted)
        if (result.isNotEmpty()) Text(text(result), color = if (result == "fleet_imported") palette.protectedText else palette.errorText)
        Spacer(Modifier.height(16.dp))
    }
}

private fun readFleetBytes(stream: java.io.InputStream, cap: Int): ByteArray {
    val bytes = ByteArray(cap + 1)
    var size = 0
    while (size < bytes.size) {
        val read = stream.read(bytes, size, bytes.size - size)
        if (read < 0) break
        if (read == 0) error("unreadable")
        size += read
    }
    return bytes.copyOf(size)
}
