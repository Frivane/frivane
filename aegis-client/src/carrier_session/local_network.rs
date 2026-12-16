//! When a failed carrier dial is this device's network and not the carrier.
//!
//! A dial refused by this host before any packet left (no such local
//! address, an invalid socket for a vanished interface) is always the
//! device's network. "Host or network unreachable" is not so plain: a filter
//! on the path can answer one carrier with an ICMP unreachable, and taking
//! that for a missing network would keep the client on the filtered carrier
//! for good. It counts as the device's network only within 30 s after a
//! change of the local path, or while the platform's check sees no physical
//! route and source to the relays at all. Otherwise it stays a refusal: the
//! carrier rests and the next one is tried.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// How long after a change of path an unreachable answer is the change's.
pub const PATH_CHANGE_WINDOW: Duration = Duration::from_secs(30);

/// When the local path last changed, in milliseconds since the first use,
/// plus one; zero for never.
static CHANGED_AT: AtomicU64 = AtomicU64::new(0);
static ROUTE_PROBE: OnceLock<fn() -> bool> = OnceLock::new();

/// The local path changed: new address, interface or gateway.
pub fn note_path_changed() {
    CHANGED_AT.store(now_millis().saturating_add(1), Ordering::Release);
}

/// Install the platform's check whether a physical route and source to the
/// relays exist right now. Without one the path is taken to be there.
pub fn set_route_probe(probe: fn() -> bool) {
    let _ = ROUTE_PROBE.set(probe);
}

/// Whether the failed dial `io` is this device's network, as of now.
pub(super) fn is_local(io: &std::io::Error) -> bool {
    let since_change = match CHANGED_AT.load(Ordering::Acquire) {
        0 => None,
        at => Some(Duration::from_millis(
            now_millis().saturating_sub(at.saturating_sub(1)),
        )),
    };
    classify(io, since_change, || {
        ROUTE_PROBE.get().is_none_or(|probe| probe())
    })
}

/// The rule itself: `since_change` is the time since the last change of
/// path, `route_now` says whether a route and source to the relays exist.
pub(super) fn classify(
    io: &std::io::Error,
    since_change: Option<Duration>,
    route_now: impl FnOnce() -> bool,
) -> bool {
    use std::io::ErrorKind::{AddrNotAvailable, HostUnreachable, NetworkUnreachable};
    // Refused here before sending: WSAEINVAL, WSAEADDRNOTAVAIL.
    if io.kind() == AddrNotAvailable
        || (cfg!(windows) && matches!(io.raw_os_error(), Some(10022 | 10049)))
    {
        return true;
    }
    // WSAENETUNREACH, WSAEHOSTUNREACH: also what an ICMP answer becomes.
    let unreachable = matches!(io.kind(), HostUnreachable | NetworkUnreachable)
        || (cfg!(windows) && matches!(io.raw_os_error(), Some(10051 | 10065)));
    unreachable && (since_change.is_some_and(|since| since <= PATH_CHANGE_WINDOW) || !route_now())
}

fn now_millis() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn a_local_refusal_is_always_the_network() {
        let error = Error::from(ErrorKind::AddrNotAvailable);
        assert!(classify(&error, None, || true));
        #[cfg(windows)]
        for code in [10022, 10049] {
            assert!(classify(&Error::from_raw_os_error(code), None, || true));
        }
    }

    #[test]
    fn an_unreachable_answer_on_a_live_path_is_the_carrier() {
        for kind in [ErrorKind::HostUnreachable, ErrorKind::NetworkUnreachable] {
            let error = Error::from(kind);
            assert!(!classify(&error, None, || true), "{kind:?}");
            assert!(
                !classify(&error, Some(Duration::from_secs(31)), || true),
                "{kind:?}"
            );
            // Right after a change of path, or with no route at all, it is the network.
            assert!(
                classify(&error, Some(Duration::from_secs(2)), || true),
                "{kind:?}"
            );
            assert!(classify(&error, None, || false), "{kind:?}");
        }
        assert!(!classify(
            &Error::from(ErrorKind::ConnectionRefused),
            Some(Duration::ZERO),
            || false
        ));
    }
}
