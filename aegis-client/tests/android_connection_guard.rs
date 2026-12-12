//! The VPN interface is closed only by the user, by the server's refusal of
//! this device, or when it is already gone. These tests drive the loop that
//! owns the interface.
use aegis_client::android_connection_guard::{
    drive, Attempt, End, RelayDoubt, MAX_WAIT, UNCONFIRMED,
};
use aegis_client::android_screen::{classify, render, Snapshot};
use std::cell::{Cell, RefCell};
use std::time::Duration;

/// Closes like a tun descriptor: when the owner of the loop drops it.
struct Interface<'a>(&'a Cell<bool>);

impl Drop for Interface<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

/// What one run of the loop did.
struct Run {
    end: End,
    attempts: u32,
    codes: Vec<&'static str>,
    waits: Vec<Duration>,
    /// Attempts that began with the interface already closed.
    open_on_plain_network: u32,
}

/// The session as the runtime runs it: it owns the interface for the whole
/// loop. `outcome` gives attempt `n`; the user disconnects after `patience`.
fn session(patience: u32, outcome: impl Fn(u32) -> Attempt) -> Run {
    session_woken(patience, outcome, |_| false)
}

fn session_woken(
    patience: u32,
    outcome: impl Fn(u32) -> Attempt,
    woken: impl Fn(usize) -> bool,
) -> Run {
    let up = Cell::new(true);
    let interface = Interface(&up);
    let attempts = Cell::new(0);
    let exposed = Cell::new(0);
    let codes = RefCell::new(Vec::new());
    let waits = RefCell::new(Vec::new());
    let end = drive(
        || attempts.get() >= patience,
        || {
            let n = attempts.get();
            attempts.set(n + 1);
            if !up.get() {
                exposed.set(exposed.get() + 1);
            }
            outcome(n)
        },
        |code| codes.borrow_mut().push(code),
        |pause| {
            waits.borrow_mut().push(pause);
            woken(waits.borrow().len() - 1)
        },
    );
    drop(interface);
    Run {
        end,
        attempts: attempts.get(),
        codes: codes.into_inner(),
        waits: waits.into_inner(),
        open_on_plain_network: exposed.get(),
    }
}

/// A day behind a blocked relay. The old loop ended at the third attempt and
/// the phone went on without the VPN.
#[test]
fn a_relay_that_never_answers_does_not_close_the_interface() {
    let run = session(2_000, |_| Attempt::Unconfirmed);
    assert_eq!(run.end, End::Stopped, "only the user ended it");
    assert_eq!(run.attempts, 2_000);
    assert_eq!(run.open_on_plain_network, 0);
    assert!(run.codes.iter().all(|code| *code == UNCONFIRMED));
}

#[test]
fn engine_panics_do_not_close_the_interface() {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let run = session(50, |_| panic!("engine"));
    std::panic::set_hook(hook);
    assert_eq!(run.end, End::Stopped);
    assert_eq!(run.attempts, 50);
    assert_eq!(run.open_on_plain_network, 0);
    assert_eq!(run.codes, vec![UNCONFIRMED; 50]);
}

#[test]
fn every_failure_in_any_order_keeps_retrying() {
    let kinds = [
        Attempt::Unconfirmed,
        Attempt::Failed {
            ran: Duration::from_millis(5),
        },
        Attempt::Bounced,
        Attempt::Held("identity_unreadable"),
        // A wrong phone clock is a local finding, not the server's refusal.
        Attempt::Held("certificate_expired"),
        Attempt::Held("certificate_not_yet_valid"),
        Attempt::Held("certificate_invalid"),
        Attempt::Held("tunnel_failed"),
        Attempt::Failed {
            ran: Duration::from_secs(3600),
        },
    ];
    let run = session(900, |n| {
        kinds[(n as usize * 7 + n as usize / 9) % kinds.len()]
    });
    assert_eq!(run.end, End::Stopped);
    assert_eq!(run.attempts, 900);
    assert_eq!(run.open_on_plain_network, 0);
}

#[test]
fn waits_grow_to_a_minute_and_a_network_change_starts_them_again() {
    let run = session(12, |_| Attempt::Unconfirmed);
    let seconds: Vec<u64> = run.waits.iter().map(Duration::as_secs).collect();
    assert_eq!(seconds, [1, 2, 4, 8, 16, 32, 60, 60, 60, 60, 60, 60]);
    for attempt in [
        Attempt::Failed {
            ran: Duration::ZERO,
        },
        Attempt::Held("identity_unreadable"),
    ] {
        let run = session(12, |_| attempt);
        assert!(run.waits.iter().all(|wait| *wait <= MAX_WAIT));
        assert!(run.waits.iter().all(|wait| !wait.is_zero()));
    }
    // The network changed during the fifth wait.
    let run = session_woken(8, |_| Attempt::Unconfirmed, |wait| wait == 4);
    let seconds: Vec<u64> = run.waits.iter().map(Duration::as_secs).collect();
    assert_eq!(seconds, [1, 2, 4, 8, 16, 1, 2, 4]);
    // A change seen inside an attempt retries without any wait.
    let run = session(5, |_| Attempt::Bounced);
    assert!(run.waits.is_empty());
}

#[test]
fn the_server_refusal_and_a_lost_interface_still_end_the_session() {
    let refused = session(100, |n| {
        if n < 4 {
            Attempt::Unconfirmed
        } else {
            Attempt::Refused("certificate_revoked")
        }
    });
    assert_eq!(refused.end, End::Refused("certificate_revoked"));
    assert_eq!(refused.attempts, 5);
    let lost = session(100, |_| Attempt::Lost);
    assert_eq!(lost.end, End::Lost);
    assert_eq!(lost.attempts, 1);
    let stopped = session(100, |_| Attempt::Stopped);
    assert_eq!(stopped.end, End::Stopped);
}

fn view(code: &str, running: bool, refused: bool) -> serde_json::Value {
    let json = render(&Snapshot {
        code,
        enrolled: true,
        lan: true,
        running,
        refused,
        renew: "idle",
        relay: "",
        transport: "quic",
        actual: "",
        language: "en",
        autostart: true,
        up_ms: 0,
        down_bps: 0,
        up_bps: 0,
        rtt_ms: None,
    });
    serde_json::from_str(&json).unwrap()
}

/// Whatever the loop publishes while nothing is confirmed, the screen must
/// not say "protected".
#[test]
fn no_published_code_claims_protection() {
    let run = session(40, |n| match n % 5 {
        0 => Attempt::Unconfirmed,
        1 => Attempt::Bounced,
        2 => Attempt::Held("certificate_expired"),
        3 => Attempt::Held("identity_unreadable"),
        _ => Attempt::Failed {
            ran: Duration::ZERO,
        },
    });
    for code in run.codes {
        assert_ne!(classify(code).phase, "protected", "{code}");
    }
    let held = view(UNCONFIRMED, true, false);
    assert_eq!(held["phase"], "error");
    assert_eq!(held["screen"], "home");
    // Running: the shell offers Disconnect and keeps the service.
    assert_eq!(held["running"], true);
    assert_eq!(held["retry_allowed"], true);
}

/// The shell ends the VPN on `retry_allowed: false`. The same code can come
/// from the phone's own clock, so the code alone must not decide it.
#[test]
fn only_a_server_refusal_tells_the_shell_to_stop() {
    for code in [
        UNCONFIRMED,
        "reconnecting",
        "identity_unreadable",
        "certificate_expired",
        "certificate_not_yet_valid",
        "certificate_invalid",
        "tunnel_failed",
        "disconnected",
    ] {
        assert_eq!(view(code, false, false)["retry_allowed"], true, "{code}");
    }
    for code in ["certificate_revoked", "certificate_expired"] {
        assert_eq!(view(code, false, true)["retry_allowed"], false, "{code}");
    }
}

#[test]
fn three_failures_in_a_row_ask_the_relay_again() {
    let doubt = RelayDoubt::default();
    for _ in 0..2 {
        doubt.failed();
        assert!(!doubt.needs_confirmation());
    }
    doubt.answered();
    for _ in 0..2 {
        doubt.failed();
    }
    assert!(!doubt.needs_confirmation());
    doubt.failed();
    assert!(doubt.needs_confirmation());
    doubt.answered();
    assert!(!doubt.needs_confirmation());
}
