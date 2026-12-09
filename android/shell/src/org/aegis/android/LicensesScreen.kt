package org.aegis.android

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
fun LicensesScreen(onBack: () -> Unit) {
    val palette = LocalPalette.current
    val text = LocalText.current
    val context = LocalContext.current
    BackHandler(onBack = onBack)
    val result by rememberNoticeChunks(context)
    Column(Modifier.fillMaxSize().background(palette.bg).padding(horizontal = 24.dp)) {
        TextButton(onClick = onBack, modifier = Modifier.heightIn(min = 48.dp)) {
            Text(text("cd_back"), color = palette.text)
        }
        Text(text("licenses_title"), color = palette.text, fontSize = 22.sp, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(12.dp))
        val loaded = result
        if (loaded == null) {
            Text(text("licenses_loading"), color = palette.text, fontSize = 16.sp)
        } else {
            loaded.fold(
                onSuccess = { chunks ->
                    LazyColumn(Modifier.weight(1f)) {
                        items(chunks) { chunk ->
                            SelectionContainer {
                                Text(chunk, color = palette.text, fontSize = 16.sp, lineHeight = 24.sp)
                            }
                        }
                    }
                },
                onFailure = { Text(text("licenses_error"), color = palette.errorText, fontSize = 16.sp) },
            )
        }
    }
}
