//! Opt-in path record: where the gRPC carrier's upload loop spends a second.
//!
//! x64-live-21 (13 Dec 2026): with the policy pauses at their profile length
//! the upload through the tunnel stayed near 1 MB/s while the carrier socket
//! had nothing in flight and the engine found the relay bridge full about 300
//! times a second. The `pace relay` lines cover only the secure carrier; the
//! stand's flows use this loop. Once a second per flow it writes the bytes
//! read from the bridge, the reads (and those under 4 KiB), the time spent
//! waiting for the bridge, in the policy pauses and in `send_data`.
use std::time::{Duration, Instant};

const SECOND: Duration = Duration::from_secs(1);
/// A read below this moved less than a third of the smallest policy chunk.
const SMALL_READ: usize = 4096;

pub(crate) struct UploadPace {
    flow: u64,
    since: Instant,
    bytes: u64,
    reads: u64,
    small: u64,
    read_wait: Duration,
    pause: Duration,
    send: Duration,
}

impl UploadPace {
    pub(crate) fn new() -> Self {
        Self {
            flow: crate::windows_path_events::current_flow(),
            since: Instant::now(),
            bytes: 0,
            reads: 0,
            small: 0,
            read_wait: Duration::ZERO,
            pause: Duration::ZERO,
            send: Duration::ZERO,
        }
    }

    pub(crate) fn read(&mut self, bytes: usize, waited: Duration) {
        self.bytes += bytes as u64;
        self.reads += 1;
        self.small += u64::from(bytes < SMALL_READ);
        self.read_wait += waited;
    }

    pub(crate) fn sent(&mut self, took: Duration) {
        self.send += took;
    }

    pub(crate) fn paused(&mut self, took: Duration) {
        self.pause += took;
        if self.since.elapsed() >= SECOND {
            if let Some(line) = self.line() {
                crate::windows_path_events::note_global(format_args!("{line}"));
            }
            *self = Self {
                flow: self.flow,
                ..Self::new()
            };
        }
    }

    fn line(&self) -> Option<String> {
        (self.bytes > 0).then(|| {
            format!(
                "pace grpc up flow={} bytes={} reads={} small={} read_wait_ms={} pause_ms={} send_ms={}",
                self.flow,
                self.bytes,
                self.reads,
                self.small,
                self.read_wait.as_millis(),
                self.pause.as_millis(),
                self.send.as_millis()
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_of_upload_names_reads_waits_and_pauses() {
        let mut pace = UploadPace::new();
        assert!(pace.line().is_none(), "nothing moved, nothing written");
        pace.read(16384, Duration::from_millis(2));
        pace.read(1400, Duration::from_millis(15));
        pace.sent(Duration::from_millis(1));
        pace.pause += Duration::from_millis(7);
        let line = pace.line().unwrap();
        assert!(
            line.ends_with("bytes=17784 reads=2 small=1 read_wait_ms=17 pause_ms=7 send_ms=1"),
            "{line}"
        );
    }
}
