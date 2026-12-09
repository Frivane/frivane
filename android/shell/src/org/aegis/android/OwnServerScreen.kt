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
fun OwnServerScreen(
    own: OwnView,
    importedKey: String,
    onImported: () -> Unit,
    onSubmit: (String, String, String, String, String, String, String) -> Unit,
    onCancel: () -> Unit,
    onAccept: (Boolean) -> Unit,
    onChoose: (Int) -> Unit,
    onKeyFile: () -> Unit,
) {
    val palette = LocalPalette.current
    val text = LocalText.current
    var host by remember { mutableStateOf("") }
    var port by remember { mutableStateOf("22") }
    var user by remember { mutableStateOf("") }
    var auth by remember { mutableStateOf("password") }
    var password by remember { mutableStateOf("") }
    var key by remember { mutableStateOf("") }
    var passphrase by remember { mutableStateOf("") }
    val secretShown = password.isNotEmpty() || key.isNotEmpty() || passphrase.isNotEmpty()
    val view = LocalView.current
    DisposableEffect(secretShown) {
        val window = (view.context as? Activity)?.window
        if (secretShown) {
            window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        if (Build.VERSION.SDK_INT >= 26) {
            view.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        }
        onDispose {
            window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            if (Build.VERSION.SDK_INT >= 26) {
                view.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_AUTO
            }
        }
    }
    LaunchedEffect(importedKey) {
        if (importedKey.isNotEmpty()) {
            key = importedKey
            auth = "key"
            password = ""
            onImported()
        }
    }
    val locked = own.busy || own.phase == "progress" || own.phase == "confirm"
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 24.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(48.dp)
                    .semantics {
                        role = Role.Button
                        contentDescription = text("cd_back")
                    }
                    .clickable(role = Role.Button, enabled = !locked, onClick = onCancel),
                contentAlignment = Alignment.Center,
            ) { Text("‹", color = palette.text, fontSize = 28.sp) }
            Text(
                when (own.intent) {
                    "update" -> text("own_update")
                    "invite" -> text("own_invite")
                    "remove" -> text("own_remove")
                    else -> text("own_title")
                },
                color = palette.text,
                fontSize = 22.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }
        val formError = own.phase == "failed" && own.code in setOf(
            "empty_host", "bad_port", "empty_user", "auth_missing", "auth_ambiguous",
            "key_invalid", "key_encrypted", "key_passphrase", "key_unsupported",
            "password_invalid", "package_invalid", "package_signature", "confirmation_required",
        )
        when {
            own.phase == "confirm" -> {
                Spacer(Modifier.height(20.dp))
                Text(text("own_fingerprint"), color = palette.muted, fontSize = 16.sp)
                Spacer(Modifier.height(12.dp))
                Text(
                    own.fingerprint,
                    color = palette.text,
                    fontSize = 16.sp,
                    fontFamily = FontFamily.Monospace,
                )
                Spacer(Modifier.height(20.dp))
                ActionButton(text("own_accept"), text("own_accept")) { onAccept(true) }
                Spacer(Modifier.height(12.dp))
                ActionButton(text("own_cancel"), text("own_cancel")) { onAccept(false) }
            }
            own.phase == "progress" -> {
                Spacer(Modifier.height(20.dp))
                LinearProgressIndicator(
                    progress = { (own.stage + 1).coerceIn(1, 5) / 5f },
                    modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)),
                    color = palette.connecting,
                    trackColor = palette.surface2,
                )
                Spacer(Modifier.height(16.dp))
                own.steps.forEach { step ->
                    val color = when (step.mark) {
                        "done" -> palette.protectedText
                        "active" -> palette.connectingText
                        "fail" -> palette.errorText
                        else -> palette.muted
                    }
                    Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                        StepMark(
                            kind = when (step.mark) {
                                "done" -> "done"
                                "fail" -> "fail"
                                else -> "wait"
                            },
                            color = color,
                        )
                        Text(step.text, color = color, fontSize = 18.sp, modifier = Modifier.padding(start = 12.dp))
                    }
                }
                Spacer(Modifier.height(12.dp))
                ActionButton(text("own_cancel"), text("own_cancel"), onCancel)
            }
            own.phase == "failed" && !formError -> {
                Spacer(Modifier.height(20.dp))
                Text(
                    if (own.text.isEmpty()) text("status_generic") else own.text,
                    color = palette.errorText,
                    fontSize = 16.sp,
                )
                Spacer(Modifier.height(20.dp))
                ActionButton(text("cd_back"), text("cd_back"), onCancel)
            }
            else -> {
                Spacer(Modifier.height(16.dp))
                OwnField(text("own_host"), host, false, !locked, KeyboardType.Text) { host = it }
                Spacer(Modifier.height(12.dp))
                OwnField(text("own_port"), port, false, !locked, KeyboardType.Number) { port = it }
                Spacer(Modifier.height(12.dp))
                OwnField(text("own_user"), user, false, !locked, KeyboardType.Text) { user = it }
                Spacer(Modifier.height(16.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Choice(text("own_password"), auth == "password", text("own_password")) {
                        if (!locked) {
                            auth = "password"
                            key = ""
                            passphrase = ""
                        }
                    }
                    Choice(text("own_key"), auth == "key", text("own_key")) {
                        if (!locked) {
                            auth = "key"
                            password = ""
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
                if (auth == "password") {
                    OwnField(text("own_password"), password, true, !locked, KeyboardType.Password) { password = it }
                } else {
                    OwnField(text("own_key_paste"), key, false, !locked, KeyboardType.Text) { key = it }
                    Spacer(Modifier.height(12.dp))
                    ActionButton(text("own_key_file"), text("own_key_file")) { if (!locked) onKeyFile() }
                    Spacer(Modifier.height(12.dp))
                    OwnField(text("own_passphrase"), passphrase, true, !locked, KeyboardType.Password) { passphrase = it }
                }
                if (formError && own.text.isNotEmpty()) {
                    Spacer(Modifier.height(12.dp))
                    Text(own.text, color = palette.errorText, fontSize = 16.sp)
                }
                Spacer(Modifier.height(20.dp))
                ActionButton(text(if (own.intent == "remove") "own_remove_confirm" else "own_install"), text("own_install")) {
                    if (!locked) {
                        val snapshotHost = host
                        val snapshotPort = port
                        val snapshotUser = user
                        val snapshotAuth = auth
                        val snapshotPassword = password
                        val snapshotKey = key
                        val snapshotPhrase = passphrase
                        password = ""
                        key = ""
                        passphrase = ""
                        onSubmit(
                            snapshotHost,
                            snapshotPort,
                            snapshotUser,
                            snapshotAuth,
                            snapshotPassword,
                            snapshotKey,
                            snapshotPhrase,
                        )
                    }
                }
            }
        }
    }
    if (own.askExisting) {
        AlertDialog(
            onDismissRequest = { onChoose(0) },
            containerColor = palette.surface,
            titleContentColor = palette.text,
            textContentColor = palette.muted,
            title = { Text(text("own_existing_title")) },
            text = { Text(if (own.askText.isEmpty()) text("own_existing_body") else own.askText) },
            confirmButton = {
                TextButton(onClick = { onChoose(1) }) { Text(text("own_existing_update"), color = palette.text) }
            },
            dismissButton = {
                Row {
                    TextButton(onClick = { onChoose(2) }) { Text(text("own_existing_reuse"), color = palette.text) }
                    TextButton(onClick = { onChoose(0) }) { Text(text("own_cancel"), color = palette.muted) }
                }
            },
        )
    }
}

@Composable
private fun OwnField(
    label: String,
    value: String,
    secret: Boolean,
    enabled: Boolean,
    keyboard: KeyboardType,
    onValue: (String) -> Unit,
) {
    val palette = LocalPalette.current
    Text(label, color = palette.muted, fontSize = 14.sp)
    Spacer(Modifier.height(6.dp))
    BasicTextField(
        value = value,
        onValueChange = { if (enabled) onValue(it) },
        enabled = enabled,
        singleLine = secret,
        textStyle = TextStyle(color = palette.text, fontSize = 16.sp),
        visualTransformation = if (secret) PasswordVisualTransformation() else VisualTransformation.None,
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = keyboard),
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(palette.surface2)
            .semantics { contentDescription = label }
            .padding(horizontal = 14.dp, vertical = 14.dp),
    )
}
