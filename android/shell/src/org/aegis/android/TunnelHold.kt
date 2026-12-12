package org.aegis.android

/*
 * What the service does when the VPN interface cannot be put up or its
 * session has ended while the user still wants the VPN. No Android calls
 * here: these rules run and can be tested without a device.
 */

/** How one try to put the interface up ended. */
internal enum class Rebuild {
    /** A new interface with a running session. */
    UP,

    /** The server refused this device. Rust decided it from its answer. */
    REFUSED,

    /** Anything else. It says nothing about the user's choice or the server. */
    FAILED,
}

/**
 * Whether a failed try may end the VPN. A network failure, a refused
 * establish() and an engine that did not start may not: the service tries
 * again and the user's choice stays "on".
 */
internal fun endsVpn(result: Rebuild, consentGone: Boolean): Boolean {
    return when (result) {
        Rebuild.UP -> false
        Rebuild.REFUSED -> true
        Rebuild.FAILED -> consentGone
    }
}

/** The user wants the VPN and no session runs. The code names the text. */
internal enum class Trouble(val code: String) {
    /** The interface is still up and passes nothing. */
    HELD("connection_unconfirmed"),

    /** Android gave no interface: apps use the plain network. */
    OPEN("interface_missing"),
}

/**
 * The status the screen and the tile show. While the service retries, the
 * idle status of the core ("disconnected") would hide both that traffic is
 * held and that Disconnect still has something to stop.
 */
internal fun shown(model: Model, trouble: Trouble?): Model {
    if (trouble == null || model.running || !model.retryAllowed) {
        return model
    }
    return model.copy(running = true, screen = "home", phase = "error", code = trouble.code)
}

/** When the supervisor tries again: after 1 s, then 2 s doubling to 60 s. */
internal class RetryPlan {
    private var backoff = FIRST_MS
    private var next = 0L

    /** True once per pause. [now] is a monotonic clock in milliseconds. */
    fun due(now: Long): Boolean {
        if (next == 0L) {
            next = now + 1_000L
        }
        if (now < next) {
            return false
        }
        next = now + backoff
        backoff = (backoff * 2).coerceAtMost(MAX_MS)
        return true
    }

    /** A session runs; [confirmed] once the relay has answered it. */
    fun running(confirmed: Boolean) {
        next = 0L
        if (confirmed) {
            backoff = FIRST_MS
        }
    }

    /** The network changed: try at the next check. */
    fun wake() {
        backoff = FIRST_MS
        next = 1L
    }

    companion object {
        const val FIRST_MS = 2_000L
        const val MAX_MS = 60_000L
    }
}
