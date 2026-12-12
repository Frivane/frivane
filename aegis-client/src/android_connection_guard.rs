//! When a VPN session may end, and how it waits when it may not.
//!
//! The session owns the tun interface: if the loop below returns, the
//! interface closes and every app goes out on the plain network. A censor can
//! cause a network error, a timeout or a failed engine, so none of them ends
//! the loop. Three things do: the user stopped the session, the server itself
//! refused this device, or the interface is already gone. Until one of them
//! happens the interface stays up and passes nothing while the relay is
//! unconfirmed.
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// One authenticated startup answer from the relay, or no answer.
pub const ACK_TIMEOUT: Duration = Duration::from_secs(15);

/// What the status says while the relay does not answer.
pub const UNCONFIRMED: &str = "connection_unconfirmed";

/// No wait between two attempts is longer than this.
pub const MAX_WAIT: Duration = Duration::from_secs(60);

const FIRST_RETRY: Duration = Duration::from_secs(1);
const MAX_FAILURE: Duration = Duration::from_secs(30);
const FIRST_HOLD: Duration = Duration::from_secs(5);

/// How one engine attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempt {
    /// The user stopped the session.
    Stopped,
    /// The server refused this device. Never used for a local finding: a
    /// wrong phone clock or an unreadable file is `Held`.
    Refused(&'static str),
    /// No authenticated startup ACK. This says nothing about device policy.
    Unconfirmed,
    /// Renewal, a network change or a settings change asked for a new
    /// engine. Reconnect at once.
    Bounced,
    /// The relay side ended or failed after `ran`. Reconnect with backoff.
    Failed { ran: Duration },
    /// The interface itself is gone. Only the shell can build a new one.
    Lost,
    /// The identity, its dates or the transport choice cannot be used right
    /// now. The interface stays up and passes nothing while the session
    /// retries; the screen shows `code`.
    Held(&'static str),
}

/// Why the session ended and the interface may close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    Stopped,
    Refused(&'static str),
    Lost,
}

/// Runs attempts until one of the three ends above. `publish` gets the code
/// the screen shows from now on; `wait` sleeps and returns true when a
/// network change asked to retry at once. A panicking attempt is an
/// unconfirmed one: the caller keeps the interface outside `attempt`.
pub fn drive(
    stopped: impl Fn() -> bool,
    mut attempt: impl FnMut() -> Attempt,
    mut publish: impl FnMut(&'static str),
    mut wait: impl FnMut(Duration) -> bool,
) -> End {
    let mut backoff = Backoff::default();
    while !stopped() {
        let ended = catch_unwind(AssertUnwindSafe(&mut attempt)).unwrap_or(Attempt::Unconfirmed);
        let (code, pause) = match backoff.next(ended) {
            Ok(next) => next,
            Err(end) => return end,
        };
        publish(code);
        if !pause.is_zero() && wait(pause) {
            backoff = Backoff::default();
        }
    }
    End::Stopped
}

struct Backoff {
    failure: Duration,
    unconfirmed: Duration,
    hold: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            failure: FIRST_RETRY,
            unconfirmed: FIRST_RETRY,
            hold: FIRST_HOLD,
        }
    }
}

impl Backoff {
    /// The status code and the pause before the next attempt, or the end.
    fn next(&mut self, attempt: Attempt) -> Result<(&'static str, Duration), End> {
        match attempt {
            Attempt::Stopped => Err(End::Stopped),
            Attempt::Refused(code) => Err(End::Refused(code)),
            Attempt::Lost => Err(End::Lost),
            Attempt::Bounced => {
                *self = Self::default();
                Ok(("connecting", Duration::ZERO))
            }
            Attempt::Failed { ran } => {
                // An attempt that stayed up longer than a minute starts again
                // from one second.
                if ran > Duration::from_secs(60) {
                    self.failure = FIRST_RETRY;
                }
                self.unconfirmed = FIRST_RETRY;
                self.hold = FIRST_HOLD;
                Ok(("reconnecting", step(&mut self.failure, MAX_FAILURE)))
            }
            Attempt::Unconfirmed => Ok((UNCONFIRMED, step(&mut self.unconfirmed, MAX_WAIT))),
            Attempt::Held(code) => Ok((code, step(&mut self.hold, MAX_WAIT))),
        }
    }
}

/// Returns the current delay and doubles it up to `cap`.
fn step(delay: &mut Duration, cap: Duration) -> Duration {
    let now = *delay;
    *delay = (now * 2).min(cap);
    now
}

/// Relay work that failed in a row since the last success. A session that was
/// confirmed once can lose its relay without any error reaching the engine;
/// the owner then asks the relay for a new ACK before it keeps saying
/// "protected".
#[derive(Default)]
pub struct RelayDoubt(AtomicU32);

impl RelayDoubt {
    const LIMIT: u32 = 3;

    pub fn answered(&self) {
        self.0.store(0, Ordering::Release);
    }

    pub fn failed(&self) {
        let _ = self
            .0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                Some(count.saturating_add(1))
            });
    }

    pub fn needs_confirmation(&self) -> bool {
        self.0.load(Ordering::Acquire) >= Self::LIMIT
    }
}
