package org.aegis.android

import org.json.JSONObject

data class Model(
    val code: String = "need_invite",
    val screen: String = "welcome",
    val phase: String = "idle",
    val step: Int = 0,
    val steps: Int = 3,
    val enrolled: Boolean = false,
    val lan: Boolean = true,
    val running: Boolean = false,
    /** False only after the server refused this device. Nothing else ends the VPN. */
    val retryAllowed: Boolean = true,
    val renew: String = "idle",
    val relay: String = "",
    val transport: String = "auto",
    val actual: String = "",
    val language: String = "system",
    val autostart: Boolean = false,
    val upMs: Long = 0,
    val downBps: Long = 0,
    val upBps: Long = 0,
    val connectionPanel: String = "",
    val rttMs: Long? = null,
)

data class OwnStep(
    val code: String = "",
    val text: String = "",
    val mark: String = "wait",
)

data class OwnView(
    val phase: String = "form",
    val code: String = "",
    val text: String = "",
    val fingerprint: String = "",
    val stage: Int = 0,
    val stageText: String = "",
    val steps: List<OwnStep> = emptyList(),
    val installed: Boolean = false,
    val removeArmed: Boolean = false,
    val askExisting: Boolean = false,
    val askText: String = "",
    val busy: Boolean = false,
    val intent: String = "install",
)

fun parseOwn(json: String): OwnView {
    return try {
        val parsed = JSONObject(json)
        val steps = ArrayList<OwnStep>()
        val raw = parsed.optJSONArray("steps")
        if (raw != null) {
            for (index in 0 until raw.length()) {
                val item = raw.optJSONObject(index) ?: continue
                steps.add(
                    OwnStep(
                        code = item.optString("code"),
                        text = item.optString("text"),
                        mark = item.optString("mark", "wait"),
                    ),
                )
            }
        }
        OwnView(
            phase = parsed.optString("phase", "form"),
            code = parsed.optString("code"),
            text = parsed.optString("text"),
            fingerprint = parsed.optString("fingerprint"),
            stage = parsed.optInt("stage", 0),
            stageText = parsed.optString("stage_text"),
            steps = steps,
            installed = parsed.optBoolean("installed", false),
            removeArmed = parsed.optBoolean("remove_armed", false),
            askExisting = parsed.optBoolean("ask_existing", false),
            askText = parsed.optString("ask_text"),
            busy = parsed.optBoolean("busy", false),
            intent = parsed.optString("intent", "install"),
        )
    } catch (_: Exception) {
        OwnView(phase = "failed", code = "internal", text = "")
    }
}

fun parseModel(json: String): Model {
    return readModel(json) ?: Model(code = "tunnel_failed", screen = "home", phase = "error")
}

/** Null when [json] is not a status: the service must not act on it. */
internal fun readModel(json: String): Model? {
    return try {
        val parsed = JSONObject(json)
        Model(
            connectionPanel = parsed.optJSONObject("connection_panel")?.toString().orEmpty(),
            code = parsed.optString("code", "need_invite"),
            screen = parsed.optString("screen", "welcome"),
            phase = parsed.optString("phase", "idle"),
            step = parsed.optInt("step", 0),
            steps = parsed.optInt("steps", 3),
            enrolled = parsed.optBoolean("enrolled", false),
            lan = parsed.optBoolean("lan", true),
            running = parsed.optBoolean("running", false),
            retryAllowed = parsed.optBoolean("retry_allowed", true),
            renew = parsed.optString("renew", "idle"),
            relay = parsed.optString("relay", ""),
            transport = parsed.optString("transport", "auto"),
            actual = parsed.optString("actual", ""),
            language = parsed.optString("language", "system"),
            autostart = parsed.optBoolean("autostart", false),
            upMs = parsed.optLong("up_ms", 0),
            downBps = parsed.optLong("down_bps", 0),
            upBps = parsed.optLong("up_bps", 0),
            rttMs = if (parsed.has("rtt_ms") && !parsed.isNull("rtt_ms")) parsed.getLong("rtt_ms") else null,
        )
    } catch (_: Exception) {
        null
    }
}

fun clock(ms: Long): String {
    val total = ms / 1000
    val hours = total / 3600
    val minutes = (total % 3600) / 60
    val seconds = total % 60
    return "%02d:%02d:%02d".format(hours, minutes, seconds)
}

fun rateParts(bps: Long): Pair<String, String> {
    val value = if (bps < 0) 0 else bps
    return when {
        value < 1000L -> value.toString() to "unit_bps"
        value < 1_000_000L -> oneDecimal(value, 1000L) to "unit_kbps"
        else -> oneDecimal(value, 1_000_000L) to "unit_mbps"
    }
}

private fun oneDecimal(value: Long, unit: Long): String {
    val tenths = (value * 10 + unit / 2) / unit
    return "${tenths / 10}.${tenths % 10}"
}

fun pace(bps: Long, text: (String) -> String): String {
    val (number, unit) = rateParts(bps)
    val mark = text("decimal_separator")
    val shown = if (mark == "." || mark.isEmpty()) number else number.replace('.', mark[0])
    return "$shown ${text(unit)}"
}

fun latencyText(ms: Long?, text: (String) -> String): String {
    if (ms == null || ms < 0) {
        return text("latency_unknown")
    }
    return text("latency_value").format(ms)
}
