package org.aegis.android

import android.content.Intent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.json.JSONObject

/*
 * What another app may ask this one for, and the question the user answers.
 * Any app and any web page can send an intent, so an intent never enrolls,
 * never connects and never reads a file. Files come in through the document
 * picker, where the user chose them.
 */

/**
 * The entry only the quick-settings tile uses. It is an activity alias that
 * is not exported, so Android refuses it to every other app; an extra on the
 * exported activity could be set by anyone.
 */
internal const val TILE_ENTRY = "org.aegis.android.TileConnectActivity"

/** True when the tile asked to connect. Reopening from recents does not ask. */
internal fun isTileRequest(intent: Intent?): Boolean {
    return intent?.component?.className == TILE_ENTRY && !fromHistory(intent)
}

/** The invitation link of a VIEW intent, or null for anything else. */
internal fun invitedLink(intent: Intent?): ByteArray? {
    if (intent?.action != Intent.ACTION_VIEW || fromHistory(intent)) {
        return null
    }
    val data = intent.data ?: return null
    val known = data.scheme == "aegis-invite" || (data.scheme == "aegis" && data.host == "invite")
    val text = data.toString()
    if (!known || text.length > 384 * 1024) {
        return null
    }
    return text.encodeToByteArray()
}

private fun fromHistory(intent: Intent): Boolean {
    return intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0
}

/**
 * An invitation that waits for an answer. [link] holds the one-use token: it
 * stays in memory, is not shown or logged, and is wiped after the answer.
 */
internal class InviteRequest(val server: String, val fingerprint: String, val link: ByteArray)

/** Null when Rust refused the link; its status says why. */
internal fun readInvite(json: String, link: ByteArray): InviteRequest? {
    return runCatching {
        val parsed = JSONObject(json)
        if (parsed.getString("code") != "invite_confirm") {
            return null
        }
        InviteRequest(parsed.getString("server"), parsed.getString("fingerprint"), link)
    }.getOrNull()
}

@Composable
internal fun InviteConfirmScreen(request: InviteRequest, onAnswer: (Boolean) -> Unit) {
    val palette = LocalPalette.current
    val text = LocalText.current
    Column(
        Modifier
            .fillMaxSize()
            .background(palette.bg)
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
    ) {
        Text(text("invite_confirm_title"), color = palette.text, fontSize = 28.sp, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(12.dp))
        Text(text("invite_confirm_body"), color = palette.text, fontSize = 16.sp)
        Spacer(Modifier.height(20.dp))
        Text(text("invite_confirm_server"), color = palette.muted, fontSize = 14.sp)
        Text(
            request.server.ifEmpty { text("server_unnamed") },
            color = palette.text,
            fontSize = 18.sp,
            fontFamily = FontFamily.Monospace,
        )
        Spacer(Modifier.height(16.dp))
        Text(text("invite_confirm_fingerprint"), color = palette.muted, fontSize = 14.sp)
        Text(request.fingerprint, color = palette.text, fontSize = 16.sp, fontFamily = FontFamily.Monospace)
        Spacer(Modifier.height(24.dp))
        ActionButton(text("invite_confirm_decline"), text("invite_confirm_decline")) { onAnswer(false) }
        Spacer(Modifier.height(12.dp))
        ActionButton(text("invite_confirm_accept"), text("invite_confirm_accept")) { onAnswer(true) }
    }
}
