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
fun HomeScreen(
    model: Model,
    onToggle: () -> Unit,
    onSettings: () -> Unit,
    backgroundHint: Boolean = false,
    onAllowBackground: () -> Unit = {},
    onShare: () -> Unit = {},
) {
    val palette = LocalPalette.current
    val text = LocalText.current
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Frivane", color = palette.text, fontSize = 22.sp, fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.size(10.dp))
            Text(
                if (model.relay.isEmpty()) text("server_unnamed") else model.relay,
                color = palette.muted,
                fontSize = 14.sp,
                modifier = Modifier
                    .clip(RoundedCornerShape(50))
                    .background(palette.surface2)
                    .padding(horizontal = 12.dp, vertical = 6.dp),
            )
            Spacer(Modifier.weight(1f))
            Box(
                modifier = Modifier
                    .size(48.dp)
                    .semantics {
                        role = Role.Button
                        contentDescription = text("cd_settings")
                    }
                    .clickable(role = Role.Button, onClick = onSettings),
                contentAlignment = Alignment.Center,
            ) {
                SettingsGear(palette.text)
            }
        }
        Column(
            modifier = Modifier.fillMaxWidth().heightIn(min = 340.dp).padding(vertical = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            ConnectButton(model, onToggle)
            Spacer(Modifier.height(18.dp))
            Text(phaseLabel(model, text), color = phaseColor(model, palette), fontSize = 28.sp, fontWeight = FontWeight.SemiBold)
            if (model.phase == "protected") {
                Spacer(Modifier.height(6.dp))
                Text(clock(model.upMs), color = palette.text, fontSize = 22.sp, fontFamily = FontFamily.Monospace)
            }
            if (model.phase == "disconnected") {
                Spacer(Modifier.height(6.dp))
                Text(
                    if (model.code == "already_enrolled") {
                        text("hint_already_enrolled")
                    } else {
                        text("hint_connect")
                    },
                    color = palette.muted,
                    fontSize = 14.sp,
                    textAlign = TextAlign.Center,
                )
            }
            if (model.renew == "expiring_soon") {
                Spacer(Modifier.height(8.dp))
                Text(text("certificate_renew_hint"), color = palette.muted, fontSize = 14.sp, textAlign = TextAlign.Center)
            }
            if (model.phase == "error") {
                Spacer(Modifier.height(8.dp))
                Text(reason(model.code, text), color = palette.errorText, fontSize = 16.sp, textAlign = TextAlign.Center)
                if (model.running && model.code != Trouble.OPEN.code) {
                    Spacer(Modifier.height(8.dp))
                    Text(text("hint_held"), color = palette.text, fontSize = 14.sp, textAlign = TextAlign.Center)
                }
            }
        }
        ConnectionPanel(model, onShare)
        if (backgroundHint) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(20.dp))
                    .background(palette.surface)
                    .padding(18.dp),
            ) {
                Text(text("hint_background"), color = palette.text, fontSize = 15.sp)
                Spacer(Modifier.height(10.dp))
                ActionButton(text("background_allow"), text("background_allow"), onAllowBackground)
            }
            Spacer(Modifier.height(12.dp))
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(20.dp))
                .background(palette.surface)
                .padding(18.dp),
        ) {
            Text(transportLine(model, text), color = palette.text, fontSize = 16.sp)
            Spacer(Modifier.height(10.dp))
            Row {
                Text(text("speed_down"), color = palette.muted, modifier = Modifier.weight(1f))
                Text(pace(model.downBps, text), color = palette.text, fontFamily = FontFamily.Monospace)
            }
            Spacer(Modifier.height(6.dp))
            Row {
                Text(text("speed_up"), color = palette.muted, modifier = Modifier.weight(1f))
                Text(pace(model.upBps, text), color = palette.text, fontFamily = FontFamily.Monospace)
            }
            Spacer(Modifier.height(6.dp))
            Row {
                Text(text("speed_latency"), color = palette.muted, modifier = Modifier.weight(1f))
                Text(latencyText(model.rttMs, text), color = palette.text, fontFamily = FontFamily.Monospace)
            }
        }
    }
}


@Composable
private fun ConnectButton(model: Model, onToggle: () -> Unit) {
    val palette = LocalPalette.current
    val text = LocalText.current
    val reduce = LocalReduceMotion.current
    val transition = rememberInfiniteTransition()
    val angle by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(tween(if (reduce) 1 else 720, easing = LinearEasing), RepeatMode.Restart),
    )
    // The same rule as the tap itself: a held tunnel is there to be stopped.
    val description = when {
        model.running || model.phase == "protected" || model.phase == "connecting" -> text("cd_disconnect")
        else -> text("cd_connect")
    }
    Box(
        modifier = Modifier
            .size(180.dp)
            .clip(CircleShape)
            .semantics {
                role = Role.Button
                contentDescription = description
            }
            .clickable(role = Role.Button, onClick = onToggle),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.fillMaxSize()) {
            val stroke = 8.dp.toPx()
            val inset = stroke / 2
            val arc = Size(size.width - stroke, size.height - stroke)
            val top = Offset(inset, inset)
            when (model.phase) {
                "protected" -> {
                    drawCircle(palette.protectedFill.copy(alpha = 0.22f), radius = size.minDimension * 0.56f)
                    drawCircle(palette.surface)
                    drawCircle(palette.protectedFill, style = Stroke(stroke))
                }
                "connecting" -> {
                    drawCircle(palette.surface2)
                    rotate(if (reduce) 40f else angle) {
                        drawArc(
                            color = palette.connecting,
                            startAngle = 0f,
                            sweepAngle = if (reduce) 90f else 270f,
                            useCenter = false,
                            topLeft = top,
                            size = arc,
                            style = Stroke(stroke, cap = StrokeCap.Round),
                        )
                    }
                }
                "error" -> {
                    drawCircle(palette.surface)
                    drawCircle(palette.error, style = Stroke(stroke))
                }
                else -> {
                    drawCircle(palette.surface)
                    drawCircle(palette.disconnected, style = Stroke(stroke))
                }
            }
        }
        OwlMark(Modifier.size(96.dp))
    }
}

@Composable
internal fun OwlMark(modifier: Modifier) {
    // The shell is compiled before app R exists; resolve resources like SettingsGear.
    val context = LocalContext.current
    val icon = context.resources.getIdentifier("aegis_owl", "drawable", context.packageName)
    Image(
        painter = painterResource(icon),
        contentDescription = "Frivane",
        modifier = modifier,
    )
}

@Composable
private fun SettingsGear(color: Color) {
    val context = LocalContext.current
    val icon = context.resources.getIdentifier("ic_settings", "drawable", context.packageName)
    if (icon != 0) {
        Image(
            painter = painterResource(icon),
            contentDescription = null,
            colorFilter = ColorFilter.tint(color),
            modifier = Modifier.size(24.dp),
        )
    }
}

private fun phaseLabel(model: Model, text: (String) -> String): String {
    return when (model.phase) {
        "protected" -> text("phase_protected")
        "connecting" -> text("phase_connecting")
        "error" -> text(if (model.running && model.code != Trouble.OPEN.code) "phase_held" else "phase_error")
        else -> text("phase_disconnected")
    }
}

private fun phaseColor(model: Model, palette: Palette): androidx.compose.ui.graphics.Color {
    return when (model.phase) {
        "protected" -> palette.protectedText
        "connecting" -> palette.connectingText
        "error" -> palette.errorText
        else -> palette.disconnectedText
    }
}

private fun transportLine(model: Model, text: (String) -> String): String {
    val actual = when (model.actual) {
        "quic" -> text("transport_quic")
        "chrome_tls" -> text("transport_chrome_tls")
        else -> ""
    }
    val pref = when (model.transport) {
        "tls" -> text("transport_tls")
        "quic" -> text("transport_quic")
        else -> text("transport_auto")
    }
    return if (model.transport == "auto" && actual.isNotEmpty()) {
        text("transport_auto_actual").format(actual)
    } else {
        pref
    }
}

