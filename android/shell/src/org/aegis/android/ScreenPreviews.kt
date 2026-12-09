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

private val previewText: (String) -> String = { name ->
    when (name) {
        "welcome_title" -> "Добро пожаловать в Frivane"
        "welcome_body" -> "Вставьте приглашение — и можно подключаться."
        "action_paste" -> "Вставить ссылку"
        "action_scan" -> "Сканировать QR"
        "action_file" -> "Открыть файл"
        "cd_paste", "cd_scan", "cd_file", "cd_connect", "cd_disconnect", "cd_settings", "cd_back" -> name
        "enroll_title" -> "Зачисление"
        "step_read" -> "Читаем приглашение"
        "step_prepare" -> "Готовим устройство"
        "step_redeem" -> "Зачисляем"
        "phase_protected" -> "Защищено"
        "phase_connecting" -> "Подключение"
        "phase_disconnected" -> "Отключено"
        "phase_error" -> "Ошибка"
        "server_unnamed" -> "Сервер"
        "speed_down" -> "Вниз"
        "speed_up" -> "Вверх"
        "speed_latency" -> "Задержка"
        "hint_connect" -> "Нажмите на сову, чтобы подключиться"
        "hint_already_enrolled" -> "Этот телефон уже подключён. Нажмите на сову, чтобы включить защиту."
        "unit_bps" -> "Б/с"
        "unit_kbps" -> "КБ/с"
        "unit_mbps" -> "МБ/с"
        "decimal_separator" -> ","
        "latency_unknown" -> "—"
        "latency_value" -> "%d мс"
        "transport_auto" -> "Авто"
        "transport_tls" -> "TLS"
        "transport_quic" -> "QUIC"
        "transport_chrome_tls" -> "Chrome TLS"
        "transport_auto_actual" -> "Авто → %s"
        "settings" -> "Настройки"
        "lan_title" -> "Локальная сеть"
        "lan_body" -> "Принтеры, NAS, VNC и устройства дома работают при подключении"
        "transport_setting" -> "Транспорт"
        "autostart_title" -> "Подключаться при запуске"
        "always_on_title" -> "Постоянный VPN и блокировка без VPN"
        "always_on_body" -> "Система может держать Frivane включённым и не пускать сеть мимо него."
        "always_on_action" -> "Открыть настройки VPN"
        "language_title" -> "Язык"
        "language_system" -> "Системный"
        "language_ru" -> "Русский"
        "language_en" -> "English"
        "language_es" -> "Español"
        "diagnostics_title" -> "Диагностика"
        "diagnostics_action" -> "Сохранить журнал"
        "about_title" -> "О приложении"
        "about_version" -> "Версия %s"
        "about_licenses" -> "MIT OR Apache-2.0 · сторонние уведомления — «Лицензии»"
        "delete_title" -> "Удалить устройство"
        "delete_question" -> "Удалить это устройство?"
        "delete_body" -> "Frivane забудет приглашение и ключи на этом телефоне. Для повторного подключения понадобится новое приглашение."
        "delete_confirm" -> "Удалить"
        "delete_cancel" -> "Отмена"
        "status_identity_unreadable" -> "Зачисление повреждено"
        "status_generic" -> "Что-то пошло не так"
        else -> name
    }
}

@Preview(name = "Welcome", uiMode = Configuration.UI_MODE_NIGHT_YES, showBackground = true)
@Preview(name = "Welcome light", uiMode = Configuration.UI_MODE_NIGHT_NO, showBackground = true)
@Composable
private fun PreviewWelcome() {
    androidx.compose.runtime.CompositionLocalProvider(LocalText provides previewText) {
        AegisTheme { WelcomeScreen(Model(), camera = true, onPaste = {}, onScan = {}, onFile = {}, onOwn = {}) }
    }
}

@Preview(name = "Enroll error", uiMode = Configuration.UI_MODE_NIGHT_YES, showBackground = true)
@Composable
private fun PreviewEnrollError() {
    androidx.compose.runtime.CompositionLocalProvider(LocalText provides previewText) {
        AegisTheme {
            EnrollScreen(
                Model(screen = "enrolling", phase = "error", step = 1, code = "invite_link_refused"),
                true,
                {},
                {},
                {},
            )
        }
    }
}

@Preview(name = "Enroll", uiMode = Configuration.UI_MODE_NIGHT_YES, showBackground = true)
@Composable
private fun PreviewEnroll() {
    androidx.compose.runtime.CompositionLocalProvider(LocalText provides previewText) {
        AegisTheme {
            EnrollScreen(Model(screen = "enrolling", phase = "connecting", step = 2), true, {}, {}, {})
        }
    }
}

@Preview(name = "Protected", uiMode = Configuration.UI_MODE_NIGHT_YES, showBackground = true)
@Preview(name = "Protected light", uiMode = Configuration.UI_MODE_NIGHT_NO, showBackground = true)
@Composable
private fun PreviewProtected() {
    androidx.compose.runtime.CompositionLocalProvider(LocalText provides previewText) {
        AegisTheme {
            HomeScreen(
                Model(
                    screen = "home",
                    phase = "protected",
                    running = true,
                    enrolled = true,
                    relay = "relay.example",
                    actual = "chrome_tls",
                    upMs = 3725000,
                    downBps = 240000,
                    upBps = 18000,
                    rttMs = 42,
                ),
                onToggle = {},
                onSettings = {},
            )
        }
    }
}

@Preview(name = "Disconnected light", uiMode = Configuration.UI_MODE_NIGHT_NO, showBackground = true)
@Preview(name = "Disconnected", uiMode = Configuration.UI_MODE_NIGHT_YES, showBackground = true)
@Composable
private fun PreviewOff() {
    androidx.compose.runtime.CompositionLocalProvider(LocalText provides previewText) {
        AegisTheme {
            HomeScreen(Model(screen = "home", phase = "disconnected", enrolled = true), {}, {})
        }
    }
}

@Preview(name = "Connecting", uiMode = Configuration.UI_MODE_NIGHT_YES, showBackground = true)
@Preview(name = "Connecting light", uiMode = Configuration.UI_MODE_NIGHT_NO, showBackground = true)
@Composable
private fun PreviewConnecting() {
    androidx.compose.runtime.CompositionLocalProvider(LocalText provides previewText) {
        AegisTheme {
            HomeScreen(Model(screen = "home", phase = "connecting", running = true, enrolled = true), {}, {})
        }
    }
}

@Preview(name = "Error", uiMode = Configuration.UI_MODE_NIGHT_YES, showBackground = true)
@Preview(name = "Error light", uiMode = Configuration.UI_MODE_NIGHT_NO, showBackground = true)
@Composable
private fun PreviewError() {
    androidx.compose.runtime.CompositionLocalProvider(LocalText provides previewText) {
        AegisTheme {
            HomeScreen(
                Model(screen = "home", phase = "error", code = "identity_unreadable", enrolled = true),
                {},
                {},
            )
        }
    }
}

@Preview(name = "Settings", uiMode = Configuration.UI_MODE_NIGHT_YES, showBackground = true)
@Composable
private fun PreviewSettings() {
    androidx.compose.runtime.CompositionLocalProvider(LocalText provides previewText) {
        AegisTheme {
            SettingsScreen(Model(enrolled = true), "0.1.0-r1", {}, {}, {}, {}, {}, {}, {}, {})
        }
    }
}
