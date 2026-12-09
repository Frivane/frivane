package org.aegis.android

import android.content.Context
import androidx.compose.runtime.Composable
import androidx.compose.runtime.State
import androidx.compose.runtime.produceState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
internal fun rememberNoticeChunks(context: Context): State<Result<List<String>>?> =
    produceState<Result<List<String>>?>(null) {
        value = withContext(Dispatchers.IO) {
            runCatching {
                context.assets.open("THIRD-PARTY-NOTICES.txt").bufferedReader(Charsets.UTF_8).use {
                    it.readText().chunked(3000)
                }
            }
        }
    }
