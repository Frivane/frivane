//! Per-second pace of carrier socket reads and of the packet engine, for
//! the opt-in Windows path record (`windows_path_events`).
//!
//! On the Windows stand a bulk download through the tunnel held the guest's
//! carrier receive window at 1 KiB: its 64 KiB socket buffer was emptied
//! about every 33 ms, at once, so the relay's queue and every new flow's
//! response headers waited behind it. These lines show whether the carrier
//! read is called late after it found the socket empty (the reading task
//! woken or scheduled late), or whether the packet engine is the slow side
//! (long iterations, packets the driver ring refused). A read line is
//! written only for a second that moved data, an engine line every second;
//! nothing at all without the record.
use std::time::{Duration, Instant};

const SECOND: Duration = Duration::from_secs(1);

/// The pace of one carrier socket's reads.
pub(crate) struct ReadPace {
    port: u16,
    since: Instant,
    bytes: u64,
    reads: u64,
    empty: u64,
    /// When the last call found the socket empty and returned Pending.
    waiting: Option<Instant>,
    late: Duration,
}

impl ReadPace {
    pub(crate) fn new(port: u16) -> Self {
        Self {
            port,
            since: Instant::now(),
            bytes: 0,
            reads: 0,
            empty: 0,
            waiting: None,
            late: Duration::ZERO,
        }
    }

    /// A read call begins; after a Pending, this is the task's wake.
    pub(crate) fn enter(&mut self) {
        if let Some(waiting) = self.waiting.take() {
            self.late = self.late.max(waiting.elapsed());
        }
    }

    /// The call returned Pending: the socket had nothing.
    pub(crate) fn empty(&mut self) {
        self.empty += 1;
        self.waiting = Some(Instant::now());
    }

    /// The call read `bytes`.
    pub(crate) fn read(&mut self, bytes: usize) {
        self.bytes += bytes as u64;
        self.reads += 1;
        if self.since.elapsed() >= SECOND {
            if let Some(line) = self.line() {
                crate::windows_path_events::note_global(format_args!("{line}"));
            }
            *self = Self::new(self.port);
        }
    }

    fn line(&self) -> Option<String> {
        (self.bytes > 0).then(|| {
            format!(
                "pace read port={} bytes={} reads={} empty={} wake_max_ms={}",
                self.port,
                self.bytes,
                self.reads,
                self.empty,
                self.late.as_millis()
            )
        })
    }
}

/// The pace of the packet engine around one device.
pub(crate) struct EnginePace {
    since: Instant,
    /// When the engine last returned from its wait: its pass starts there.
    woke: Option<Instant>,
    passes: u64,
    pass_max: Duration,
    waited: Duration,
    wait_max: Duration,
    received: u64,
    sent: u64,
    refused: u64,
    /// Packets received or written in the pass now running.
    pass_work: u64,
    /// Waits a relay bridge ended this second.
    bridge_wakes: u64,
    /// Whether a relay bridge ended the last wait.
    bridge_woke: bool,
    /// The pass now running left a flow waiting for room in its bridge.
    bridge_full: bool,
    /// The wait that ended before the pass now running, until it receives.
    last_wait: Option<Duration>,
    /// Waits of `LATE_WAIT` or more whose pass then received a packet: a
    /// packet the device's read event should have ended the wait for.
    late: u64,
    /// Passes after a wait that moved nothing and were not a bridge wake:
    /// the wait ran out its timer.
    empty: u64,
    /// Passes that left a flow waiting for room in its relay bridge.
    full: u64,
}

impl Default for EnginePace {
    fn default() -> Self {
        Self {
            since: Instant::now(),
            woke: None,
            passes: 0,
            pass_max: Duration::ZERO,
            waited: Duration::ZERO,
            wait_max: Duration::ZERO,
            received: 0,
            sent: 0,
            refused: 0,
            pass_work: 0,
            bridge_wakes: 0,
            bridge_woke: false,
            bridge_full: false,
            last_wait: None,
            late: 0,
            empty: 0,
            full: 0,
        }
    }
}

impl EnginePace {
    pub(crate) fn received(&mut self) {
        self.received += 1;
        self.pass_work += 1;
        if self.last_wait.take().is_some_and(|wait| wait >= LATE_WAIT) {
            self.late += 1;
        }
    }

    /// Whether the pass now ending received or wrote a packet. Data from
    /// the relay waiting in a flow's bridge does not wake the engine's wait,
    /// and Windows stretches its 1 ms wait to a timer tick (15.6 ms) or
    /// more, while a pass moves at most one 32 KiB socket buffer per flow:
    /// a download through the tunnel stopped near 2 MB/s and new flows'
    /// headers waited behind it. A pass that moved packets is followed by
    /// another at once; a pass that moved nothing waits as before.
    pub(crate) fn pass_moved(&self) -> bool {
        self.pass_work > 0
    }

    /// Whether the next wait also ends on relay bridges. A bridge wake whose
    /// pass moved nothing (the flow has no room for the bridge's data yet)
    /// does not end the next one: a bridge that stays readable cannot spin
    /// the engine, and the app's acknowledgement or the timer ends it.
    ///
    /// A flow whose bridge refused its bytes waits for room: Windows signals
    /// that once, after the refused write, so the wait keeps the bridges'
    /// event. Without it the relay's room went unseen until the timer tick,
    /// and an upload moved one 32 KiB flow buffer per 15.6 ms tick: 1.0–1.8
    /// MB/s up on x86_64 against 11 MB/s direct (x64-live-14).
    pub(crate) fn waits_on_bridges(&self) -> bool {
        !self.bridge_woke || self.pass_moved() || self.bridge_full
    }

    /// The pass left a flow holding bytes its relay bridge refused.
    pub(crate) fn bridge_full(&mut self) {
        self.bridge_full = true;
    }

    /// The pass moved TCP bytes between a flow and its relay bridge. An
    /// upload moves bytes into the bridge while no packet crosses the
    /// device until the app's next segment, and a wait after such a pass
    /// held the app to one 15.6 ms timer tick per bridge buffer: 0.4 MB/s
    /// up on x86_64 against 10.9 MB/s down. Moved bytes are work.
    pub(crate) fn bridged(&mut self) {
        self.pass_work += 1;
    }

    /// A packet to the host: written, or refused by a full ring.
    pub(crate) fn sent(&mut self, written: bool) {
        if written {
            self.sent += 1;
            self.pass_work += 1;
        } else {
            self.refused += 1;
        }
    }

    /// The engine waits; the pass that led here has ended.
    pub(crate) fn wait_begins(&mut self) -> Instant {
        let now = Instant::now();
        if let Some(woke) = self.woke.take() {
            self.passes += 1;
            self.pass_max = self.pass_max.max(now - woke);
            self.empty += u64::from(self.pass_work == 0 && !self.bridge_woke);
            self.full += u64::from(self.bridge_full);
        }
        now
    }

    /// The wait that began at `began` ended, by a relay bridge or not.
    pub(crate) fn wait_ended(&mut self, began: Instant, bridge: bool) {
        let now = Instant::now();
        let waited = now - began;
        self.waited += waited;
        self.wait_max = self.wait_max.max(waited);
        self.woke = Some(now);
        self.last_wait = Some(waited);
        self.pass_work = 0;
        self.bridge_full = false;
        self.bridge_woke = bridge;
        self.bridge_wakes += u64::from(bridge);
        if now - self.since >= SECOND {
            if let Some(line) = self.line() {
                crate::windows_path_events::note_global(format_args!("{line}"));
            }
            // The carrier sockets' TCP state, once a second beside the engine.
            #[cfg(windows)]
            if crate::windows_path_events::recording() {
                crate::windows_relay_pace::carrier_lines();
            }
            *self = Self {
                woke: self.woke,
                bridge_woke: self.bridge_woke,
                ..Self::default()
            };
        }
    }

    fn line(&self) -> Option<String> {
        // A quiet second is written too when bridges woke the engine or it
        // made more passes than its timer allows: a spinning engine shows.
        // With the opt-in path record every second is written, so an idle
        // window's passes and bridge wakes add up exactly (x64-live-15: idle
        // CPU rose while the quiet seconds left no line).
        let quiet_spin = self.bridge_wakes > 0 || self.passes > QUIET_PASSES;
        let every_second = crate::windows_path_events::recording();
        (self.sent + self.received + self.refused > 0 || quiet_spin || every_second).then(|| {
            format!(
                "pace engine passes={} pass_max_ms={} waited_ms={} wait_max_ms={} in={} out={} refused={} bridge={} late={} empty={} full={}",
                self.passes,
                self.pass_max.as_millis(),
                self.waited.as_millis(),
                self.wait_max.as_millis(),
                self.received,
                self.sent,
                self.refused,
                self.bridge_wakes,
                self.late,
                self.empty,
                self.full
            )
        })
    }
}

/// More passes in a second than a 1 ms timer allows, with nothing moved.
const QUIET_PASSES: u64 = 1100;

/// A wait this long that ends with a packet to read is a late wake: the
/// Windows timer tick is 15.6 ms, a read event ends a wait well within it.
/// x64-live-18: the engine waited ~950 ms a second during an upload of
/// 700 packets a second; these counts tell a lost read wake (late), a timer
/// that ran out with nothing to do (empty) and a slow relay (full) apart.
const LATE_WAIT: Duration = Duration::from_millis(10);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_pace_line_names_the_late_wake_and_only_a_moving_second() {
        let mut pace = ReadPace::new(54264);
        assert_eq!(pace.line(), None);
        pace.enter();
        pace.read(1000);
        pace.enter();
        pace.empty();
        pace.waiting = Some(Instant::now() - Duration::from_millis(30));
        pace.enter();
        pace.read(64_000);
        let line = pace.line().unwrap();
        assert!(line.starts_with("pace read port=54264 bytes=65000 reads=2 empty=1"));
        let late: u64 = line.rsplit('=').next().unwrap().parse().unwrap();
        assert!((30..1000).contains(&late), "{line}");
    }

    #[test]
    fn an_engine_pace_line_counts_passes_waits_and_refused_packets() {
        let mut pace = EnginePace::default();
        assert_eq!(pace.line(), None);
        let began = pace.wait_begins();
        pace.wait_ended(began, false);
        pace.received();
        pace.sent(true);
        pace.sent(false);
        let began = pace.wait_begins();
        pace.wait_ended(began, true);
        let line = pace.line().unwrap();
        assert!(line.starts_with("pace engine passes=1 "), "{line}");
        assert!(
            line.ends_with(" in=1 out=1 refused=1 bridge=1 late=0 empty=0 full=0"),
            "{line}"
        );
    }

    #[test]
    fn only_a_pass_that_moved_packets_skips_the_next_wait() {
        let mut pace = EnginePace::default();
        assert!(!pace.pass_moved());
        pace.sent(false);
        assert!(!pace.pass_moved(), "a refused packet moved nothing");
        pace.sent(true);
        assert!(pace.pass_moved());
        let began = pace.wait_begins();
        pace.wait_ended(began, false);
        assert!(!pace.pass_moved(), "each pass starts without work");
        pace.received();
        assert!(pace.pass_moved());
    }

    #[test]
    fn a_quiet_second_is_written_only_when_bridges_woke_or_the_engine_spun() {
        let pace = EnginePace {
            passes: QUIET_PASSES,
            ..EnginePace::default()
        };
        assert_eq!(pace.line(), None, "a 1 ms timer's passes are quiet");
        let pace = EnginePace {
            passes: QUIET_PASSES + 1,
            ..EnginePace::default()
        };
        assert!(pace
            .line()
            .unwrap()
            .contains(" in=0 out=0 refused=0 bridge=0 "));
        let pace = EnginePace {
            bridge_wakes: 1,
            ..EnginePace::default()
        };
        assert!(pace.line().unwrap().contains(" bridge=1 "));
    }

    #[test]
    fn a_bridge_wake_that_moved_nothing_does_not_end_the_next_wait() {
        let mut pace = EnginePace::default();
        assert!(pace.waits_on_bridges());
        let began = pace.wait_begins();
        pace.wait_ended(began, true);
        assert!(!pace.waits_on_bridges(), "the pass after it moved nothing");
        pace.sent(true);
        assert!(pace.waits_on_bridges(), "the pass after it moved a packet");
        let began = pace.wait_begins();
        pace.wait_ended(began, false);
        assert!(pace.waits_on_bridges());
    }

    #[test]
    fn a_flow_waiting_for_room_in_its_bridge_keeps_the_bridges_in_the_wait() {
        let mut pace = EnginePace::default();
        let began = pace.wait_begins();
        pace.wait_ended(began, true);
        assert!(!pace.waits_on_bridges(), "a bridge wake that moved nothing");
        pace.bridge_full();
        assert!(!pace.pass_moved(), "a refused write is not work");
        assert!(
            pace.waits_on_bridges(),
            "the relay's room must end the wait, not the timer tick"
        );
        let began = pace.wait_begins();
        pace.wait_ended(began, true);
        assert!(
            !pace.waits_on_bridges(),
            "each pass reports a full bridge again or not at all"
        );
    }

    #[test]
    fn bytes_moved_to_a_bridge_are_work_that_skips_the_next_wait() {
        let mut pace = EnginePace::default();
        let began = pace.wait_begins();
        pace.wait_ended(began, true);
        assert!(!pace.pass_moved());
        pace.bridged();
        assert!(pace.pass_moved(), "an upload pass moved bytes, not packets");
        assert!(pace.waits_on_bridges());
        let began = pace.wait_begins();
        pace.wait_ended(began, false);
        assert!(!pace.pass_moved(), "each pass starts without work");
    }

    #[test]
    fn late_wakes_empty_timers_and_full_bridges_are_counted_apart() {
        let mut pace = EnginePace::default();
        // A wait that ran out its tick, then a pass with a packet: late.
        let began = pace.wait_begins();
        pace.wait_ended(began - LATE_WAIT, false);
        pace.received();
        pace.received();
        // A short wait ended by the read event: not late.
        let began = pace.wait_begins();
        pace.wait_ended(began, false);
        pace.received();
        // A wait whose pass moved nothing: the timer ran out.
        let began = pace.wait_begins();
        pace.wait_ended(began - LATE_WAIT, false);
        // A bridge wake whose pass moved nothing is not a timer.
        let began = pace.wait_begins();
        pace.wait_ended(began, true);
        // A pass that left a flow waiting for room in its bridge.
        let began = pace.wait_begins();
        pace.wait_ended(began, false);
        pace.bridge_full();
        let began = pace.wait_begins();
        pace.wait_ended(began, false);
        let line = pace.line().unwrap();
        assert!(line.ends_with(" late=1 empty=2 full=1"), "{line}");
    }
}
