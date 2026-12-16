//! How UDP flows share the relay sessions of one device with TCP.
//!
//! Every relayed TCP connection and UDP flow is one relay session, and a
//! device has a fixed number of them. A UDP flow has no end of its own: it
//! holds its session until it has been idle for 30 to 60 seconds. Programs
//! that open a socket per datagram used to fill all sessions that way, and
//! then every new TCP connection failed until the first of them expired.
//!
//! UDP gets a share that leaves room for TCP. A new flow past the share takes
//! the place of the one that has been silent longest, in both directions. A
//! flow silent for less than [`QUIET_FLOOR`] is never closed; when there is
//! no other, the new UDP flow is refused.
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

/// Sessions the relay grants one device unless its operator set another
/// value (`AdmissionLimits::max_sessions_per_peer`), and also what the
/// carrier pool holds at the server's default: four connections of 32
/// streams. The client does not learn another value.
const DEVICE_SESSIONS: usize = 128;
/// Not used by flows: relayed DNS questions, the policy check, and sessions
/// just closed here that the relay still counts.
const SPARE_SESSIONS: usize = 16;
const FLOW_SESSIONS: usize = DEVICE_SESSIONS - SPARE_SESSIONS;
/// TCP always has at least this many, whatever UDP does.
const TCP_SESSIONS: usize = 32;
const UDP_SESSIONS: usize = FLOW_SESSIONS - TCP_SESSIONS;

/// A flow silent for less than this keeps its session. Calls and games send
/// many packets a second, and WebRTC renews its consent at least every 6
/// seconds (RFC 7675) even when both sides are muted.
pub const QUIET_FLOOR: Duration = Duration::from_secs(10);

/// UDP flows allowed beside `tcp` open TCP connections.
pub fn udp_share(tcp: usize) -> usize {
    UDP_SESSIONS.min(FLOW_SESSIONS.saturating_sub(tcp))
}

/// The flow to close for a new one: the longest silent, if that is at least
/// [`QUIET_FLOOR`]. Each entry is a flow and how long it has been silent.
pub fn quietest<K>(flows: impl Iterator<Item = (K, Duration)>) -> Option<K> {
    flows
        .filter(|(_, silent)| *silent >= QUIET_FLOOR)
        .max_by_key(|(_, silent)| *silent)
        .map(|(key, _)| key)
}

/// UDP sessions open in this process, shared by the Linux client's two UDP
/// captures: both draw on the same device's sessions.
#[derive(Clone, Default)]
pub struct UdpSessions(Arc<AtomicUsize>);

impl UdpSessions {
    pub fn open(&self) -> UdpSession {
        self.0.fetch_add(1, Ordering::AcqRel);
        UdpSession(self.clone())
    }

    /// UDP has its whole share. These captures do not see the TCP count.
    pub fn full(&self) -> bool {
        self.0.load(Ordering::Acquire) >= udp_share(0)
    }
}

/// One counted session, until it is dropped with its flow.
pub struct UdpSession(UdpSessions);

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.0 .0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// When the relay side of a flow last spoke, written by its reply task.
#[derive(Clone)]
pub struct LastHeard(Arc<Mutex<Instant>>);

impl LastHeard {
    pub fn new(at: Instant) -> Self {
        Self(Arc::new(Mutex::new(at)))
    }

    pub fn heard(&self, at: Instant) {
        *self.0.lock().unwrap_or_else(|error| error.into_inner()) = at;
    }

    /// How long both directions have been silent at `now`.
    pub fn silent(&self, last_sent: Instant, now: Instant) -> Duration {
        let heard = *self.0.lock().unwrap_or_else(|error| error.into_inner());
        now.saturating_duration_since(heard.max(last_sent))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_budget_matches_what_the_relay_grants_by_default() {
        let relay = aegis_core::secure_channel::AdmissionLimits::default();
        assert_eq!(DEVICE_SESSIONS, relay.max_sessions_per_peer);
        assert_eq!(relay.max_sessions_per_device, None);
    }

    #[test]
    fn udp_gives_way_to_tcp_but_never_takes_its_reserve() {
        assert_eq!(udp_share(0), 80);
        assert_eq!(udp_share(32), 80);
        assert_eq!(udp_share(33), 79);
        assert_eq!(udp_share(112), 0);
        assert_eq!(udp_share(400), 0);
    }

    #[test]
    fn only_the_longest_silent_flow_past_the_floor_is_chosen() {
        let silent = |ms| Duration::from_millis(ms);
        let floor = QUIET_FLOOR.as_millis() as u64;
        let speaking = [("call", silent(20)), ("consent", silent(6_000))];
        assert_eq!(quietest(speaking.into_iter()), None);
        assert_eq!(quietest([("at", silent(floor - 1))].into_iter()), None);
        assert_eq!(quietest([("at", silent(floor))].into_iter()), Some("at"));
        let mixed = [
            ("call", silent(20)),
            ("scan", silent(floor + 1)),
            ("old", silent(floor + 9_000)),
        ];
        assert_eq!(quietest(mixed.into_iter()), Some("old"));
    }

    #[test]
    fn a_flow_that_only_listens_is_not_silent() {
        let start = Instant::now();
        let heard = LastHeard::new(start);
        let later = start + Duration::from_secs(30);
        assert_eq!(heard.silent(start, later), Duration::from_secs(30));
        heard.heard(start + Duration::from_secs(29));
        assert_eq!(heard.silent(start, later), Duration::from_secs(1));
        assert_eq!(heard.silent(later, later), Duration::ZERO);
    }

    #[test]
    fn both_captures_count_into_one_share() {
        let sessions = UdpSessions::default();
        let other = sessions.clone();
        let mut held: Vec<_> = (0..79).map(|_| sessions.open()).collect();
        assert!(!other.full());
        held.push(other.open());
        assert!(sessions.full());
        held.pop();
        assert!(!sessions.full());
    }
}
