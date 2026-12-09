package org.aegis.android

import android.app.Activity
import android.content.res.Configuration
import android.os.Build
import android.view.View
import android.view.WindowManager
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
fun WelcomeScreen(
    model: Model,
    camera: Boolean,
    onPaste: () -> Unit,
    onScan: () -> Unit,
    onFile: () -> Unit,
    onOwn: () -> Unit,
) {
    val palette = LocalPalette.current
    val text = LocalText.current
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.height(28.dp))
        OwlMark(Modifier.size(84.dp))
        Spacer(Modifier.height(20.dp))
        Text(
            text("welcome_title"),
            color = palette.text,
            fontSize = 28.sp,
            fontWeight = FontWeight.SemiBold,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(8.dp))
        Text(
            text("welcome_body"),
            color = palette.muted,
            fontSize = 16.sp,
            textAlign = TextAlign.Center,
        )
        if (model.phase == "error") {
            Spacer(Modifier.height(16.dp))
            Text(
                reason(model.code, text),
                color = palette.errorText,
                fontSize = 16.sp,
                textAlign = TextAlign.Center,
            )
        }
        Spacer(Modifier.height(28.dp))
        ActionButton(text("action_paste"), text("cd_paste"), onPaste)
        Spacer(Modifier.height(12.dp))
        if (camera) {
            ActionButton(text("action_scan"), text("cd_scan"), onScan)
            Spacer(Modifier.height(12.dp))
        }
        ActionButton(text("action_file"), text("cd_file"), onFile)
        Spacer(Modifier.height(12.dp))
        ActionButton(text("action_own"), text("cd_own"), onOwn)
    }
}

@Composable
fun EnrollScreen(
    model: Model,
    camera: Boolean,
    onPaste: () -> Unit,
    onScan: () -> Unit,
    onFile: () -> Unit,
) {
    val palette = LocalPalette.current
    val text = LocalText.current
    val names = listOf("step_read", "step_prepare", "step_redeem")
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
    ) {
        Text(text("enroll_title"), color = palette.text, fontSize = 28.sp, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(20.dp))
        LinearProgressIndicator(
            progress = { model.step.coerceIn(0, model.steps).toFloat() / model.steps.coerceAtLeast(1) },
            modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)),
            color = if (model.phase == "error") palette.error else palette.protectedFill,
            trackColor = palette.surface2,
        )
        Spacer(Modifier.height(20.dp))
        names.forEachIndexed { index, name ->
            val n = index + 1
            val failed = model.phase == "error" && n == model.step
            val passed = n < model.step || (model.phase == "protected" && n <= model.step)
            val active = !failed && !passed && n == model.step
            val label = when {
                failed -> palette.errorText
                passed -> palette.protectedText
                active -> palette.connectingText
                else -> palette.muted
            }
            Row(
                modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
                verticalAlignment = Alignment.Top,
            ) {
                StepMark(
                    kind = when {
                        failed -> "fail"
                        passed -> "done"
                        else -> "wait"
                    },
                    color = when {
                        failed -> palette.error
                        passed -> palette.protectedFill
                        else -> palette.muted
                    },
                )
                Column(Modifier.padding(start = 12.dp).weight(1f)) {
                    Text(text(name), color = label, fontSize = 18.sp)
                    if (failed) {
                        Spacer(Modifier.height(4.dp))
                        Text(reason(model.code, text), color = palette.errorText, fontSize = 14.sp)
                    }
                }
            }
        }
        if (model.phase == "error" && (model.step < 1 || model.step > names.size)) {
            Spacer(Modifier.height(12.dp))
            Text(reason(model.code, text), color = palette.errorText, fontSize = 16.sp)
        }
        if (model.phase == "error") {
            Spacer(Modifier.height(20.dp))
            ActionButton(text("action_paste"), text("cd_paste"), onPaste)
            Spacer(Modifier.height(12.dp))
            if (camera) {
                ActionButton(text("action_scan"), text("cd_scan"), onScan)
                Spacer(Modifier.height(12.dp))
            }
            ActionButton(text("action_file"), text("cd_file"), onFile)
        }
    }
}

@Composable
fun SettingsScreen(
    model: Model,
    version: String,
    onBack: () -> Unit,
    onLan: (Boolean) -> Unit,
    onTransport: (String) -> Unit,
    onAutostart: (Boolean) -> Unit,
    onLanguage: (String) -> Unit,
    onAlwaysOn: () -> Unit,
    onDiagnostics: () -> Unit,
    onDelete: () -> Unit,
    batteryFree: Boolean = true,
    onAllowBackground: () -> Unit = {},
    onBatterySettings: () -> Unit = {},
    ownServer: Boolean = false,
    ownRemoveArmed: Boolean = false,
    onOwnUpdate: () -> Unit = {},
    onOwnInvite: () -> Unit = {},
    onOwnRemove: () -> Unit = {},
    onOwnConfirmRemove: () -> Unit = {},
    onOwnDismissRemove: () -> Unit = {},
    onSplitTunnel: () -> Unit = {},
    onFleetEnvelope: () -> Unit = {},
) {
    val palette = LocalPalette.current
    val text = LocalText.current
    var confirm by remember { mutableStateOf(false) }
    var licenses by remember { mutableStateOf(false) }
    if (licenses) {
        LicensesScreen { licenses = false }
        return
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .padding(horizontal = 24.dp),
    ) {
    Column(
        modifier = Modifier
            .weight(1f)
            .verticalScroll(rememberScrollState())
            .padding(top = 24.dp, bottom = 12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(48.dp)
                    .semantics {
                        role = Role.Button
                        contentDescription = text("cd_back")
                    }
                    .clickable(role = Role.Button, onClick = onBack),
                contentAlignment = Alignment.Center,
            ) {
                Text("‹", color = palette.text, fontSize = 28.sp)
            }
            Text(text("settings"), color = palette.text, fontSize = 22.sp, fontWeight = FontWeight.SemiBold)
        }
        Spacer(Modifier.height(12.dp))
        if (ownServer) {
            SettingCard {
                Text(text("own_server"), color = palette.text, fontSize = 18.sp)
                Spacer(Modifier.height(8.dp))
                ActionButton(text("own_update"), text("own_update"), onOwnUpdate)
                Spacer(Modifier.height(8.dp))
                ActionButton(text("own_invite"), text("own_invite"), onOwnInvite)
                Spacer(Modifier.height(8.dp))
                DangerButton(text("own_remove"), onOwnRemove)
            }
            Spacer(Modifier.height(12.dp))
        }
        SettingCard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f).padding(end = 12.dp)) {
                    Text(text("lan_title"), color = palette.text, fontSize = 18.sp)
                    Text(text("lan_body"), color = palette.muted, fontSize = 14.sp)
                }
                Switch(
                    checked = model.lan,
                    onCheckedChange = onLan,
                    modifier = Modifier.semantics { contentDescription = text("lan_title") },
                )
            }
        }
        Spacer(Modifier.height(12.dp))
        SettingCard {
            ActionButton(text("split_title"), text("split_title"), onSplitTunnel)
        }
        Spacer(Modifier.height(12.dp))
        SettingCard {
            ActionButton(text("fleet_title"), text("fleet_title"), onFleetEnvelope)
        }
        Spacer(Modifier.height(12.dp))
        SettingCard {
            Text(text("transport_setting"), color = palette.text, fontSize = 18.sp)
            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("auto" to "transport_auto", "tls" to "transport_tls", "quic" to "transport_quic").forEach { (id, label) ->
                    Choice(text(label), model.transport == id, text(label)) { onTransport(id) }
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        SettingCard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(text("autostart_title"), color = palette.text, fontSize = 18.sp, modifier = Modifier.weight(1f))
                Switch(
                    checked = model.autostart,
                    onCheckedChange = onAutostart,
                    modifier = Modifier.semantics { contentDescription = text("autostart_title") },
                )
            }
        }
        Spacer(Modifier.height(12.dp))
        SettingCard {
            Text(text("always_on_title"), color = palette.text, fontSize = 18.sp)
            Text(text("always_on_body"), color = palette.muted, fontSize = 14.sp)
            Spacer(Modifier.height(8.dp))
            ActionButton(text("always_on_action"), text("always_on_action"), onAlwaysOn)
        }
        Spacer(Modifier.height(12.dp))
        SettingCard {
            Text(text("background_title"), color = palette.text, fontSize = 18.sp)
            Text(
                text(if (batteryFree) "background_ok" else "background_body"),
                color = palette.muted,
                fontSize = 14.sp,
            )
            Spacer(Modifier.height(8.dp))
            if (!batteryFree) {
                ActionButton(text("background_allow"), text("background_allow"), onAllowBackground)
                Spacer(Modifier.height(8.dp))
            }
            ActionButton(text("background_settings"), text("background_settings"), onBatterySettings)
            Spacer(Modifier.height(8.dp))
            Text(text("background_samsung"), color = palette.muted, fontSize = 13.sp)
        }
        Spacer(Modifier.height(12.dp))
        SettingCard {
            Text(text("language_title"), color = palette.text, fontSize = 18.sp)
            Spacer(Modifier.height(10.dp))
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("system" to "language_system", "ru" to "language_ru", "en" to "language_en", "es" to "language_es").forEach { (id, label) ->
                    Choice(text(label), model.language == id, text(label)) { onLanguage(id) }
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        SettingCard {
            Text(text("diagnostics_title"), color = palette.text, fontSize = 18.sp)
            Spacer(Modifier.height(8.dp))
            ActionButton(text("diagnostics_action"), text("diagnostics_action"), onDiagnostics)
        }
        Spacer(Modifier.height(12.dp))
        SettingCard {
            Text(text("about_title"), color = palette.text, fontSize = 18.sp)
            Text(text("about_version").format(version), color = palette.muted, fontSize = 14.sp)
            Text(text("about_licenses"), color = palette.muted, fontSize = 14.sp)
            ActionButton(text("licenses_title"), text("licenses_title"), { licenses = true })
        }
        Spacer(Modifier.height(12.dp))
    }
        Spacer(Modifier.height(8.dp))
        DangerButton(text("delete_title")) { confirm = true }
        Spacer(Modifier.height(16.dp))
    }
    if (confirm) {
        AlertDialog(
            onDismissRequest = { confirm = false },
            containerColor = palette.surface,
            titleContentColor = palette.text,
            textContentColor = palette.muted,
            title = { Text(text("delete_question")) },
            text = { Text(text("delete_body")) },
            confirmButton = {
                TextButton(onClick = {
                    confirm = false
                    onDelete()
                }) { Text(text("delete_confirm"), color = palette.errorText) }
            },
            dismissButton = {
                TextButton(onClick = { confirm = false }) { Text(text("delete_cancel"), color = palette.text) }
            },
        )
    }
    if (ownRemoveArmed) {
        AlertDialog(
            onDismissRequest = onOwnDismissRemove,
            containerColor = palette.surface,
            titleContentColor = palette.text,
            textContentColor = palette.muted,
            title = { Text(text("own_remove_question")) },
            text = { Text(text("own_remove_body")) },
            confirmButton = {
                TextButton(onClick = onOwnConfirmRemove) {
                    Text(text("own_remove_confirm"), color = palette.errorText)
                }
            },
            dismissButton = {
                TextButton(onClick = onOwnDismissRemove) { Text(text("delete_cancel"), color = palette.text) }
            },
        )
    }
}

@Composable
private fun SettingCard(content: @Composable () -> Unit) {
    val palette = LocalPalette.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(palette.surface)
            .padding(16.dp),
    ) { content() }
}

@Composable
internal fun Choice(label: String, selected: Boolean, description: String, onClick: () -> Unit) {
    val palette = LocalPalette.current
    Text(
        label,
        color = if (selected) palette.onAccent else palette.text,
        fontSize = 14.sp,
        textAlign = TextAlign.Center,
        modifier = Modifier
            .heightIn(min = 48.dp)
            .widthIn(min = 48.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(if (selected) palette.protectedFill else palette.surface2)
            .clickable(role = Role.Button, onClick = onClick)
            .semantics { contentDescription = description }
            .padding(horizontal = 14.dp, vertical = 14.dp),
    )
}

@Composable
internal fun ActionButton(label: String, description: String, onClick: () -> Unit) {
    val palette = LocalPalette.current
    Text(
        label,
        color = palette.text,
        fontSize = 16.sp,
        textAlign = TextAlign.Center,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 52.dp)
            .clip(RoundedCornerShape(14.dp))
            .background(palette.surface2)
            .clickable(role = Role.Button, onClick = onClick)
            .semantics {
                role = Role.Button
                contentDescription = description
            }
            .padding(vertical = 14.dp),
    )
}

@Composable
private fun DangerButton(label: String, onClick: () -> Unit) {
    val palette = LocalPalette.current
    Text(
        label,
        color = palette.errorText,
        fontSize = 16.sp,
        textAlign = TextAlign.Center,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 52.dp)
            .clip(RoundedCornerShape(14.dp))
            .border(1.5.dp, palette.errorText, RoundedCornerShape(14.dp))
            .clickable(role = Role.Button, onClick = onClick)
            .semantics {
                role = Role.Button
                contentDescription = label
            }
            .padding(vertical = 14.dp),
    )
}

@Composable
internal fun StepMark(kind: String, color: Color) {
    Canvas(Modifier.size(22.dp).padding(top = 2.dp)) {
        val width = 2.4.dp.toPx()
        when (kind) {
            "done" -> {
                drawLine(color, Offset(size.width * 0.18f, size.height * 0.52f), Offset(size.width * 0.42f, size.height * 0.76f), width, cap = StrokeCap.Round)
                drawLine(color, Offset(size.width * 0.42f, size.height * 0.76f), Offset(size.width * 0.84f, size.height * 0.26f), width, cap = StrokeCap.Round)
            }
            "fail" -> {
                drawLine(color, Offset(size.width * 0.22f, size.height * 0.22f), Offset(size.width * 0.78f, size.height * 0.78f), width, cap = StrokeCap.Round)
                drawLine(color, Offset(size.width * 0.78f, size.height * 0.22f), Offset(size.width * 0.22f, size.height * 0.78f), width, cap = StrokeCap.Round)
            }
            else -> drawCircle(color, radius = size.minDimension * 0.16f)
        }
    }
}

internal fun reason(code: String, text: (String) -> String): String {
    val key = "status_$code"
    val value = text(key)
    return if (value == key) text("status_generic") else value
}
