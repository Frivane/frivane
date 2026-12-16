//! The published link state of the service process. A console client publishes
//! nothing: the window looks at the service only.
use aegis_core::{
    link_state::{Link, Record},
    windows_tunnel::link_record::{clear, read, uptime_ms, write},
};
use std::{sync::Mutex, time::Duration};

/// The published state and when it began.
static CURRENT: Mutex<Option<(Link, u64)>> = Mutex::new(None);

/// Three refused logins close the whole address at the relay for five minutes,
/// for every device behind it. A restart by Windows must not repeat them every
/// fifteen seconds. Connect forgets the record, so a person never waits.
const REFUSED_PAUSE: Duration = Duration::from_secs(600);

fn store(link: Link, since_ms: u64) {
    let record = Record {
        link,
        pid: std::process::id(),
        since_ms,
        written_ms: uptime_ms(),
    };
    if write(&record).is_err() {
        tracing::warn!("link state not published");
    }
}

/// Takes over from the process before this one. A reason it left stays shown
/// until the relay answers, so the window does not flicker between restarts.
pub(crate) fn begin() {
    let (link, since) = match read() {
        Some(left) if left.link.is_reason() => (left.link, left.since_ms),
        _ => (Link::Connecting, uptime_ms()),
    };
    set(link, since);
}

fn set(link: Link, since: u64) {
    *CURRENT.lock().unwrap_or_else(|error| error.into_inner()) = Some((link, since));
    store(link, since);
}

/// This start-up failed for `link`. The pause counts from the last refusal.
pub(crate) fn failed(link: Link) {
    if link == Link::DeviceRejected && pause_left().is_zero() {
        set(link, uptime_ms());
    } else {
        publish(link);
    }
}

pub(crate) fn publish(link: Link) {
    let current = *CURRENT.lock().unwrap_or_else(|error| error.into_inner());
    match current {
        // `begin` was not called: not the service.
        None => {}
        Some((shown, _)) if shown == link => beat(),
        Some(_) => set(link, uptime_ms()),
    }
}

/// Called every few seconds while the service lives.
pub(crate) fn beat() {
    let current = *CURRENT.lock().unwrap_or_else(|error| error.into_inner());
    if let Some((link, since)) = current {
        store(link, since);
    }
}

/// After a stop on request there is nothing to explain.
pub(crate) fn end() {
    let current = CURRENT
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .take();
    if current.is_some() && clear().is_err() {
        tracing::warn!("link state not cleared");
    }
}

/// How long this start must wait before it may ask a relay that refused this
/// device.
pub(crate) fn pause_left() -> Duration {
    match *CURRENT.lock().unwrap_or_else(|error| error.into_inner()) {
        Some((Link::DeviceRejected, since)) => {
            REFUSED_PAUSE.saturating_sub(Duration::from_millis(uptime_ms().saturating_sub(since)))
        }
        _ => Duration::ZERO,
    }
}
