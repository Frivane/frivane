package org.aegis.android

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Checkbox
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun SplitTunnelScreen(onBack: () -> Unit, onSaved: () -> Unit) {
    val context = LocalContext.current
    val palette = LocalPalette.current
    val text = LocalText.current
    val scope = rememberCoroutineScope()
    var result by remember { mutableStateOf<Result<List<SplitApp>>?>(null) }
    var selected by remember { mutableStateOf(emptySet<String>()) }
    var query by remember { mutableStateOf("") }
    var saving by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf(false) }
    BackHandler { if (!saving) onBack() }
    LaunchedEffect(Unit) {
        val loaded = withContext(Dispatchers.IO) { runCatching { readSplitApps(context) } }
        selected = loaded.getOrNull()?.filter { it.selected }?.map { it.name }?.toSet() ?: emptySet()
        result = loaded
    }
    fun save(names: Set<String>) {
        saving = true
        scope.launch {
            val saved = withContext(Dispatchers.IO) { runCatching { saveSplitApps(context, names) } }
            saving = false
            failed = saved.isFailure
            if (saved.isSuccess) onSaved()
        }
    }
    Column(Modifier.fillMaxSize().background(palette.bg).padding(horizontal = 24.dp)) {
        TextButton(onClick = onBack, enabled = !saving) { Text(text("cd_back")) }
        Text(text("split_title"), color = palette.text, fontSize = 22.sp)
        LazyColumn(Modifier.weight(1f)) {
            item {
                Text(text("split_body"), color = palette.muted, fontSize = 14.sp)
                Text(text("split_vpn_visible"), color = palette.muted, fontSize = 14.sp)
                Text(text("split_suggestions"), color = palette.muted, fontSize = 14.sp)
            }
            if (result == null) {
                item { Text(text("split_loading"), color = palette.text) }
            } else if (result?.isFailure == true) {
                item { Text(text("split_error"), color = palette.errorText) }
            } else {
                item {
                    OutlinedTextField(value = query, onValueChange = { query = it },
                        label = { Text(text("split_search")) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                }
                items(result?.getOrNull().orEmpty().filter {
                    it.label.contains(query, ignoreCase = true) || it.name.contains(query, ignoreCase = true)
                }, key = { it.name }) { app ->
                    SplitAppRow(app, app.name in selected, saving) { checked ->
                        selected = if (checked) selected + app.name else selected - app.name
                    }
                }
            }
            if (failed) item { Text(text("split_error"), color = palette.errorText) }
        }
        if (result?.isSuccess == true) {
            TextButton(onClick = { save(selected) }, enabled = !saving) { Text(text("split_save")) }
        } else if (result?.isFailure == true) {
            TextButton(onClick = { save(emptySet()) }, enabled = !saving) { Text(text("split_reset")) }
        }
    }
}

@Composable
private fun SplitAppRow(app: SplitApp, checked: Boolean, saving: Boolean, onChecked: (Boolean) -> Unit) {
    val palette = LocalPalette.current
    val text = LocalText.current
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(app.label, color = palette.text, fontSize = 16.sp)
            Text(app.name, color = palette.muted, fontSize = 12.sp)
            if (!app.eligible) Text(text("split_required"), color = palette.muted, fontSize = 12.sp)
            if (app.suggested) Text(text("split_suggested"), color = palette.muted, fontSize = 12.sp)
        }
        Checkbox(checked = checked, onCheckedChange = onChecked, enabled = !saving && (app.eligible || checked))
    }
}
