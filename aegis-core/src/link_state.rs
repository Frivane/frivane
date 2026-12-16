//! What the Windows service knows about its link to the relay, and the record
//! that tells the notification-area window.
//!
//! The service being up says nothing about the relay, so the window must not
//! guess. The service publishes one of the states below; the window shows it
//! only while the record belongs to the running service process.
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    /// No authenticated answer yet.
    Connecting,
    /// The relay gave an authenticated answer.
    Confirmed,
    /// The relay does not answer. This says nothing about the device.
    ServerSilent,
    /// The relay itself refused this device inside the authenticated channel.
    DeviceRejected,
    /// The device certificate ended by this PC's clock.
    CertificateExpired,
    /// Windows has no route to any relay address.
    NoNetwork,
}

const LINKS: [(Link, &str, u32); 6] = [
    (Link::Connecting, "connecting", 20),
    (Link::Confirmed, "confirmed", 50),
    (Link::ServerSilent, "server_silent", 21),
    (Link::DeviceRejected, "device_rejected", 22),
    (Link::CertificateExpired, "certificate_expired", 23),
    (Link::NoNetwork, "no_network", 24),
];

impl Link {
    pub fn code(self) -> &'static str {
        LINKS
            .iter()
            .find(|row| row.0 == self)
            .map_or("", |row| row.1)
    }

    fn from_code(code: &str) -> Option<Self> {
        LINKS.iter().find(|row| row.1 == code).map(|row| row.0)
    }

    /// The service-specific exit code of a service that stopped in this state.
    pub fn exit_stage(self) -> u32 {
        LINKS
            .iter()
            .find(|row| row.0 == self)
            .map_or(0, |row| row.2)
    }

    /// The window has something to explain in this state.
    pub fn is_reason(self) -> bool {
        !matches!(self, Self::Connecting | Self::Confirmed)
    }

    /// The reason a stopped service left in its exit code, if it left one.
    pub fn from_exit_stage(stage: u32) -> Option<Self> {
        LINKS
            .iter()
            .find(|row| row.2 == stage && row.0.is_reason())
            .map(|row| row.0)
    }
}

/// One published state. Times are milliseconds since Windows started: every
/// process reads the same clock and changing the date does not move it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub link: Link,
    pub pid: u32,
    /// When the link entered this state.
    pub since_ms: u64,
    /// When the service last wrote the record; it does so every few seconds.
    pub written_ms: u64,
}

/// The service writes every `HEARTBEAT`; an older record is a hung service.
pub const HEARTBEAT: Duration = Duration::from_secs(5);
const STALE: Duration = Duration::from_secs(30);

impl Record {
    pub fn encode(&self) -> String {
        format!(
            "1 {} {} {} {}",
            self.link.code(),
            self.pid,
            self.since_ms,
            self.written_ms
        )
    }

    pub fn decode(text: &str) -> Option<Self> {
        let mut parts = text.split(' ');
        if parts.next() != Some("1") {
            return None;
        }
        let record = Self {
            link: Link::from_code(parts.next()?)?,
            pid: parts.next()?.parse().ok()?,
            since_ms: parts.next()?.parse().ok()?,
            written_ms: parts.next()?.parse().ok()?,
        };
        parts.next().is_none().then_some(record)
    }

    /// The link of the service process `pid` at `now_ms`. A record left by
    /// another process, or one the service stopped refreshing, is no answer.
    pub fn current(&self, pid: u32, now_ms: u64) -> Option<Link> {
        let age = now_ms.saturating_sub(self.written_ms);
        (pid != 0 && self.pid == pid && u128::from(age) < STALE.as_millis()).then_some(self.link)
    }
}

/// How one piece of relay work ended, seen from the packet engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Ended without a relay error, or the relay refused only the target.
    Served,
    Failed,
    /// The relay refused the device inside the authenticated channel.
    Rejected,
}

/// Turns flow outcomes and direct questions to the relay into one state.
///
/// A failed flow alone never changes the state: one broken site looks the
/// same. It makes the service ask the relay at once. Without any traffic the
/// service asks nothing, so an idle PC sends no regular signal.
#[derive(Debug)]
pub struct Tracker {
    link: Link,
    since: Duration,
    /// Last authenticated answer.
    answered: Duration,
    asked: Option<Duration>,
    doubt: bool,
    /// Relay work since the last answer.
    used: bool,
    /// Questions in a row without a good answer.
    misses: u32,
}

/// Failing flows cause at most one question per this time.
const ASK_GAP: Duration = Duration::from_secs(5);
/// Traffic without a failure is still asked about after this time: a flow can
/// hang without an error.
const ANSWER_AGE: Duration = Duration::from_secs(60);
const SILENT_GAPS: [u64; 3] = [2, 5, 10];
/// Each question from a refused device counts as a failed login at the relay,
/// and three of them close the whole address for five minutes.
const REJECTED_GAPS: [u64; 2] = [5, 600];

impl Tracker {
    /// `link` is what the start-up handshake found.
    pub fn new(link: Link, now: Duration) -> Self {
        Self {
            link,
            since: now,
            answered: now,
            asked: None,
            doubt: false,
            used: false,
            misses: 0,
        }
    }

    pub fn link(&self) -> Link {
        self.link
    }

    /// The PC slept: what was true before says nothing about now.
    pub fn woke(&mut self, now: Duration) {
        self.asked = None;
        if self.flows_allowed() {
            self.enter(Link::Connecting, now);
        }
    }

    pub fn since(&self) -> Duration {
        self.since
    }

    /// New flows have no chance while the relay refuses the device.
    pub fn flows_allowed(&self) -> bool {
        !matches!(self.link, Link::DeviceRejected | Link::CertificateExpired)
    }

    fn enter(&mut self, link: Link, now: Duration) {
        if self.link != link {
            self.link = link;
            self.since = now;
            self.misses = 0;
        }
    }

    pub fn flow(&mut self, outcome: Outcome, now: Duration) {
        self.used = true;
        match outcome {
            Outcome::Served => {}
            Outcome::Failed => self.doubt = true,
            Outcome::Rejected => {
                if self.link != Link::DeviceRejected {
                    self.asked = Some(now);
                }
                self.enter(Link::DeviceRejected, now);
            }
        }
    }

    /// Whether to ask the relay now.
    pub fn should_ask(&self, now: Duration) -> bool {
        let since_asked = self.asked.map(|at| now.saturating_sub(at));
        let waited = |gap: Duration| since_asked.is_none_or(|since| since >= gap);
        let step =
            |gaps: &[u64]| Duration::from_secs(gaps[(self.misses as usize).min(gaps.len() - 1)]);
        match self.link {
            Link::Confirmed => {
                (self.doubt && waited(ASK_GAP))
                    || (self.used && now.saturating_sub(self.answered) >= ANSWER_AGE)
            }
            Link::DeviceRejected => waited(step(&REJECTED_GAPS)),
            Link::CertificateExpired => false,
            _ => waited(step(&SILENT_GAPS)),
        }
    }

    pub fn asking(&mut self, now: Duration) {
        self.asked = Some(now);
        self.doubt = false;
        self.used = false;
    }

    pub fn answer(&mut self, outcome: Outcome, now: Duration) {
        self.asked = Some(now);
        match outcome {
            Outcome::Served => {
                self.answered = now;
                self.enter(Link::Confirmed, now);
                self.misses = 0;
            }
            Outcome::Rejected => {
                self.misses = self
                    .misses
                    .saturating_add(u32::from(self.link == Link::DeviceRejected));
                self.enter(Link::DeviceRejected, now);
            }
            Outcome::Failed => {
                self.misses = self.misses.saturating_add(1);
                // A relay that closes the address after refused logins is
                // silent too. Only a good answer clears a refusal.
                if self.link != Link::DeviceRejected {
                    self.enter(Link::ServerSilent, now);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    #[test]
    fn one_failed_flow_asks_at_once_and_only_the_answer_changes_the_state() {
        let mut tracker = Tracker::new(Link::Confirmed, at(0));
        assert!(!tracker.should_ask(at(3000)), "an idle PC sends no signal");
        tracker.flow(Outcome::Failed, at(3000));
        assert_eq!(tracker.link(), Link::Confirmed);
        assert!(tracker.should_ask(at(3000)));
        tracker.asking(at(3000));
        tracker.answer(Outcome::Served, at(3001));
        assert_eq!(tracker.link(), Link::Confirmed);
        tracker.flow(Outcome::Failed, at(3002));
        assert!(
            !tracker.should_ask(at(3005)),
            "one broken site costs little"
        );
        assert!(tracker.should_ask(at(3006)));
        tracker.asking(at(3006));
        tracker.answer(Outcome::Failed, at(3010));
        assert_eq!(tracker.link(), Link::ServerSilent);
        assert_eq!(tracker.since(), at(3010));
    }

    #[test]
    fn hanging_traffic_without_an_error_is_asked_about_after_a_minute() {
        let mut tracker = Tracker::new(Link::Confirmed, at(0));
        tracker.flow(Outcome::Served, at(59));
        assert!(!tracker.should_ask(at(59)));
        assert!(tracker.should_ask(at(60)));
    }

    #[test]
    fn a_silent_server_is_asked_again_without_a_click() {
        let mut tracker = Tracker::new(Link::Confirmed, at(0));
        tracker.flow(Outcome::Failed, at(10));
        let mut now = at(10);
        let mut waits = Vec::new();
        for _ in 0..5 {
            let from = now;
            while !tracker.should_ask(now) {
                now += at(1);
            }
            waits.push((now - from).as_secs());
            tracker.asking(now);
            tracker.answer(Outcome::Failed, now);
            assert_eq!(tracker.link(), Link::ServerSilent);
        }
        assert_eq!(waits, [0, 2, 5, 10, 10]);
        tracker.answer(Outcome::Served, now);
        assert_eq!(tracker.link(), Link::Confirmed);
    }

    #[test]
    fn only_the_relays_own_refusal_says_revoked_and_only_its_answer_clears_it() {
        let mut tracker = Tracker::new(Link::Confirmed, at(0));
        tracker.flow(Outcome::Rejected, at(10));
        assert_eq!(tracker.link(), Link::DeviceRejected);
        assert!(!tracker.flows_allowed());
        assert!(!tracker.should_ask(at(14)));
        assert!(tracker.should_ask(at(15)), "a passing refusal clears soon");
        tracker.asking(at(15));
        // The relay now ignores this address; that is not a lost server.
        tracker.answer(Outcome::Failed, at(16));
        assert_eq!(tracker.link(), Link::DeviceRejected);
        assert_eq!(tracker.since(), at(10));
        assert!(!tracker.should_ask(at(600)));
        assert!(tracker.should_ask(at(616)));
        tracker.asking(at(616));
        tracker.answer(Outcome::Served, at(617));
        assert_eq!(tracker.link(), Link::Confirmed);
        assert!(tracker.flows_allowed());
    }

    #[test]
    fn after_sleep_the_old_answer_is_not_shown() {
        let mut tracker = Tracker::new(Link::Confirmed, at(0));
        tracker.woke(at(9000));
        assert_eq!(tracker.link(), Link::Connecting);
        assert!(tracker.should_ask(at(9000)));
        tracker.flow(Outcome::Rejected, at(9001));
        tracker.woke(at(9900));
        assert_eq!(tracker.link(), Link::DeviceRejected);
        assert!(tracker.should_ask(at(9900)));
    }

    #[test]
    fn a_record_counts_only_for_its_own_live_service() {
        let record = Record {
            link: Link::Confirmed,
            pid: 42,
            since_ms: 1_000,
            written_ms: 90_000,
        };
        assert_eq!(Record::decode(&record.encode()), Some(record));
        assert_eq!(record.current(42, 95_000), Some(Link::Confirmed));
        assert_eq!(record.current(43, 95_000), None);
        assert_eq!(record.current(0, 95_000), None);
        assert_eq!(record.current(42, 120_000), None, "a hung service");
        for bad in [
            "",
            "1",
            "2 confirmed 1 2 3",
            "1 green 1 2 3",
            "1 confirmed 1 2 3 4",
        ] {
            assert_eq!(Record::decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn exit_codes_name_only_reasons() {
        for (link, _, stage) in LINKS {
            assert_eq!(
                Link::from_exit_stage(stage),
                link.is_reason().then_some(link)
            );
            assert_eq!(link.exit_stage(), stage);
        }
        assert_eq!(Link::from_exit_stage(10), None);
    }
}
