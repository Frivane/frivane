//! Trace-level timestamps along the new-flow path: ingress accept, the relay
//! branch, the relay plan, each transport attempt with its dial, open and
//! first bytes. Built to locate the ~1 s pause before a new flow opens any
//! transport to the relay (F20 stage 3 observation, CHG-2026-11-14-34).
//!
//! Privacy: only static stage/detail names and numbers (a process-local flow
//! counter, monotonic microseconds, counts). No address, host, port, profile,
//! path or payload is recorded. The events are TRACE under one target, so the
//! default filters (`warn`, `info`, and the installed `RUST_LOG=info`) drop
//! them; the default private log format renders no field even when a filter
//! admits them. A lab sees them only with an explicit
//! `RUST_LOG=...,aegis_client::flow_timing=trace` and `--diagnostic-logs`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

static NEXT_FLOW: AtomicU64 = AtomicU64::new(1);
static ORIGIN: OnceLock<Instant> = OnceLock::new();

/// Microseconds since the first timing call in this process (monotonic).
pub(crate) fn mono_us() -> u64 {
    duration_us(ORIGIN.get_or_init(Instant::now).elapsed())
}

fn duration_us(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

/// A process-wide event without a flow id (ingress accept, dial internals).
/// Sequential lab flows correlate with their flow by `mono_us`.
pub(crate) fn mark(stage: &'static str, detail: &'static str, value: u64) {
    tracing::trace!(
        target: "aegis_client::flow_timing",
        flow = 0u64,
        stage,
        detail,
        value,
        mono_us = mono_us(),
        elapsed_us = 0u64,
        "flow_timing"
    );
}

/// One relay tunnel: a fresh id and the clock its later stages are timed by.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FlowClock {
    id: u64,
    started: Instant,
}

impl FlowClock {
    pub(crate) fn start(stage: &'static str) -> Self {
        let clock = Self {
            id: NEXT_FLOW.fetch_add(1, Ordering::Relaxed),
            started: Instant::now(),
        };
        clock.mark(stage, "", 0);
        clock
    }

    #[cfg(test)]
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn mark(&self, stage: &'static str, detail: &'static str, value: u64) {
        tracing::trace!(
            target: "aegis_client::flow_timing",
            flow = self.id,
            stage,
            detail,
            value,
            mono_us = mono_us(),
            elapsed_us = duration_us(self.started.elapsed()),
            "flow_timing"
        );
    }
}

/// Retransmissions and RTT the kernel kept for a just connected relay TCP
/// socket: a dropped and retransmitted SYN shows here, not as a pause.
#[cfg(target_os = "linux")]
pub(crate) fn mark_tcp_info(stream: &tokio::net::TcpStream) {
    use std::os::fd::AsRawFd;
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: a valid socket fd and a correctly sized output buffer.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&mut info as *mut libc::tcp_info).cast(),
            &mut len,
        )
    };
    if rc == 0 {
        mark(
            "relay_tcp_info",
            "total_retrans",
            u64::from(info.tcpi_total_retrans),
        );
        mark("relay_tcp_info", "rtt_us", u64::from(info.tcpi_rtt));
    } else {
        mark("relay_tcp_info", "unavailable", 0);
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn mark_tcp_info(_stream: &tokio::net::TcpStream) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn capture(private: bool, filter: &str, emit: impl FnOnce()) -> String {
        let out = Capture::default();
        let writer = out.clone();
        let builder = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
            .with_ansi(false)
            .with_writer(move || writer.clone());
        if private {
            let subscriber = builder
                .event_format(crate::runtime_event_stream::PrivateEventFormat)
                .finish();
            tracing::subscriber::with_default(subscriber, emit);
        } else {
            tracing::subscriber::with_default(builder.finish(), emit);
        }
        let bytes = out.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn diagnostic_trace_shows_ordered_stages_with_one_flow_id() {
        let text = capture(false, "warn,aegis_client::flow_timing=trace", || {
            let flow = FlowClock::start("relay_tunnel_entered");
            flow.mark("relay_attempt_started", "masque_derived", 1);
            mark("relay_quic_connect_started", "", 0);
        });
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert!(
            lines[0].contains("stage=\"relay_tunnel_entered\""),
            "{text}"
        );
        assert!(
            lines[1].contains("stage=\"relay_attempt_started\""),
            "{text}"
        );
        assert!(lines[1].contains("detail=\"masque_derived\""), "{text}");
        assert!(lines[2].contains("flow=0"), "{text}");
        for line in &lines {
            assert!(line.contains("TRACE"), "{line}");
            assert!(line.contains("mono_us="), "{line}");
            assert!(line.contains("elapsed_us="), "{line}");
        }
        let id = |line: &str| {
            line.split("flow=")
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap()
        };
        assert!(id(lines[0]) > 0);
        assert_eq!(id(lines[0]), id(lines[1]));
    }

    #[test]
    fn default_filters_drop_timing_and_private_format_renders_no_field() {
        for filter in ["warn", "info", "debug"] {
            let text = capture(false, filter, || {
                FlowClock::start("relay_tunnel_entered").mark("relay_attempt_started", "x", 7);
            });
            assert!(text.is_empty(), "{filter}: {text}");
        }
        let text = capture(true, "aegis_client::flow_timing=trace", || {
            FlowClock::start("relay_tunnel_entered").mark("relay_attempt_started", "https_ws", 7);
        });
        assert!(!text.is_empty());
        for line in text.lines() {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            let object = value.as_object().unwrap();
            let mut names: Vec<&str> = object.keys().map(String::as_str).collect();
            names.sort_unstable();
            assert_eq!(names, ["diagnostics", "event_code", "level"], "{line}");
            assert_eq!(object["event_code"], "runtime_event");
        }
    }

    #[test]
    fn flow_ids_are_distinct_and_clocks_are_monotonic() {
        let first = FlowClock::start("a");
        let second = FlowClock::start("b");
        assert!(second.id() > first.id());
        let before = mono_us();
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert!(mono_us() >= before + 1_000);
    }
}
