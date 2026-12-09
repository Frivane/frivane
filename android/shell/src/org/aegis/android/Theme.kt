package org.aegis.android

import android.app.Activity
import android.view.View
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView

data class Palette(
    val bg: Color,
    val surface: Color,
    val surface2: Color,
    val text: Color,
    val muted: Color,
    val protectedFill: Color,
    val protectedText: Color,
    val connecting: Color,
    val connectingText: Color,
    val disconnected: Color,
    val disconnectedText: Color,
    val error: Color,
    val errorText: Color,
    val onAccent: Color,
)

private val Dark = Palette(
    bg = Color(0xFF0B1220),
    surface = Color(0xFF111A2E),
    surface2 = Color(0xFF17223A),
    text = Color(0xFFE6EDF7),
    muted = Color(0xFF94A3B8),
    protectedFill = Color(0xFF2DD4BF),
    protectedText = Color(0xFF2DD4BF),
    connecting = Color(0xFFF59E0B),
    connectingText = Color(0xFFF59E0B),
    disconnected = Color(0xFF64748B),
    disconnectedText = Color(0xFF94A3B8),
    error = Color(0xFFEF4444),
    errorText = Color(0xFFEF4444),
    onAccent = Color(0xFF0B1220),
)

private val Light = Palette(
    bg = Color(0xFFF8FAFC),
    surface = Color(0xFFFFFFFF),
    surface2 = Color(0xFFE8EEF6),
    text = Color(0xFF0B1220),
    muted = Color(0xFF475569),
    protectedFill = Color(0xFF2DD4BF),
    protectedText = Color(0xFF0F766E),
    connecting = Color(0xFFF59E0B),
    connectingText = Color(0xFFB45309),
    disconnected = Color(0xFF64748B),
    disconnectedText = Color(0xFF64748B),
    error = Color(0xFFEF4444),
    errorText = Color(0xFFB91C1C),
    onAccent = Color(0xFF0B1220),
)

val LocalPalette = staticCompositionLocalOf { Dark }
val LocalText = staticCompositionLocalOf<(String) -> String> { { it } }
val LocalReduceMotion = staticCompositionLocalOf { false }

@Composable
fun AegisTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val palette = if (dark) Dark else Light
    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect { paintBars(view, dark) }
    }
    val reduce = !view.isInEditMode && android.provider.Settings.Global.getFloat(
        view.context.contentResolver,
        android.provider.Settings.Global.ANIMATOR_DURATION_SCALE,
        1f,
    ) == 0f
    val scheme = if (dark) {
        darkColorScheme(
            primary = palette.protectedFill,
            onPrimary = palette.onAccent,
            background = palette.bg,
            onBackground = palette.text,
            surface = palette.surface,
            onSurface = palette.text,
            surfaceVariant = palette.surface2,
            onSurfaceVariant = palette.muted,
            error = palette.error,
            onError = palette.onAccent,
            outline = palette.disconnected,
        )
    } else {
        lightColorScheme(
            primary = palette.protectedText,
            onPrimary = Color(0xFFF8FAFC),
            background = palette.bg,
            onBackground = palette.text,
            surface = palette.surface,
            onSurface = palette.text,
            surfaceVariant = palette.surface2,
            onSurfaceVariant = palette.muted,
            error = palette.errorText,
            onError = Color(0xFFF8FAFC),
            outline = palette.disconnected,
        )
    }
    CompositionLocalProvider(
        LocalPalette provides palette,
        LocalReduceMotion provides reduce,
    ) {
        MaterialTheme(colorScheme = scheme, content = content)
    }
}

private fun paintBars(view: View, dark: Boolean) {
    val window = (view.context as? Activity)?.window ?: return
    val bg = if (dark) 0xFF0B1220.toInt() else 0xFFF8FAFC.toInt()
    window.statusBarColor = bg
    window.navigationBarColor = bg
    if (android.os.Build.VERSION.SDK_INT >= 30) {
        val light = if (dark) 0 else android.view.WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
        window.insetsController?.setSystemBarsAppearance(
            light,
            android.view.WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                android.view.WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS,
        )
    }
}
