//! Unattended renewal of the selected outer Geneva lease.
//!
//! A selected runtime holds a bounded lease (`max_duration_secs`, at most one
//! hour). Expiry is a fault path: the native worker fails closed. Renewal is
//! therefore an orderly stop shortly before the deadline. The client drains
//! its sessions, quiesces the runtime as a requested normal stop and exits
//! with `RENEWAL_EXIT_CODE`. The selected unit restarts it; the next start
//! goes through the same blocked recovery and exact guard bind as the first
//! one, which grants a fresh lease. No state carries across the boundary and
//! no authenticated stream is replayed: every session reconnects from scratch.
use std::time::Duration;

/// Exit status of an orderly renewal boundary (`EX_TEMPFAIL`).
pub(crate) const RENEWAL_EXIT_CODE: u8 = 75;
const MIN_MARGIN: Duration = Duration::from_secs(5);
const MAX_MARGIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(500);

/// Terminal error of a clean renewal boundary. `main` maps it, and only it
/// when nothing else is chained, to `RENEWAL_EXIT_CODE`.
#[derive(Debug, thiserror::Error)]
#[error(
    "selected relay Geneva lease renewal boundary; the unit restarts the client for a fresh lease"
)]
pub(crate) struct LeaseRenewal;

/// How long before the deadline the orderly stop starts: a tenth of the
/// lease, kept between 5 and 60 seconds and never more than half the lease.
pub(crate) fn renewal_margin(lease: Duration) -> Duration {
    (lease / 10).clamp(MIN_MARGIN, MAX_MARGIN).min(lease / 2)
}

/// Whether a started, healthy runtime has reached its renewal margin.
pub(crate) fn renewal_reached(remaining: Duration, lease: Duration) -> bool {
    remaining <= renewal_margin(lease)
}

/// Resolves once `observe` reports a started runtime inside its margin.
/// `observe` returns `None` while no runtime runs (a fallback rung that was
/// never needed, or a failed one, which the failure watch owns) and
/// `Some((remaining, lease))` otherwise. Unselected profiles never resolve.
pub(crate) async fn wait_for_renewal(
    selected: bool,
    mut observe: impl FnMut() -> Option<(Duration, Duration)>,
) -> &'static str {
    if !selected {
        return std::future::pending().await;
    }
    loop {
        if let Some((remaining, lease)) = observe() {
            if renewal_reached(remaining, lease) {
                return "selected relay Geneva lease reached its renewal margin";
            }
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Whether a terminal client error is exactly the clean renewal boundary.
/// A boundary that also failed its cleanup keeps the ordinary failure status.
pub(crate) fn is_clean_renewal(error: &anyhow::Error) -> bool {
    error.chain().count() == 1 && error.downcast_ref::<LeaseRenewal>().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn margin_is_bounded_and_never_consumes_the_lease() {
        let s = Duration::from_secs;
        assert_eq!(renewal_margin(s(3600)), s(60));
        assert_eq!(renewal_margin(s(900)), s(60));
        assert_eq!(renewal_margin(s(300)), s(30));
        assert_eq!(renewal_margin(s(30)), s(5));
        assert_eq!(renewal_margin(s(6)), s(3));
        assert_eq!(renewal_margin(s(1)), Duration::from_millis(500));
        for lease in 1..=3600 {
            assert!(renewal_margin(s(lease)) < s(lease));
        }
    }

    #[test]
    fn reached_only_inside_the_margin() {
        let lease = Duration::from_secs(900);
        assert!(!renewal_reached(Duration::from_secs(61), lease));
        assert!(renewal_reached(Duration::from_secs(60), lease));
        assert!(renewal_reached(Duration::ZERO, lease));
    }

    #[tokio::test(start_paused = true)]
    async fn unselected_and_unstarted_runtimes_never_renew() {
        let unselected = tokio::time::timeout(
            Duration::from_secs(7200),
            wait_for_renewal(false, || panic!("unselected runtime must not be observed")),
        )
        .await;
        assert!(unselected.is_err());
        let probes = Cell::new(0u32);
        let unstarted = tokio::time::timeout(
            Duration::from_secs(7200),
            wait_for_renewal(true, || {
                probes.set(probes.get() + 1);
                None
            }),
        )
        .await;
        assert!(unstarted.is_err());
        assert!(probes.get() > 1);
    }

    #[tokio::test(start_paused = true)]
    async fn started_runtime_renews_before_its_deadline() {
        let lease = Duration::from_secs(900);
        let started = tokio::time::Instant::now();
        let reason = wait_for_renewal(true, || {
            Some((lease.saturating_sub(started.elapsed()), lease))
        })
        .await;
        assert!(reason.contains("renewal"));
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_secs(840));
        assert!(elapsed < lease);
    }

    #[test]
    fn only_an_unchained_boundary_maps_to_the_renewal_status() {
        assert!(is_clean_renewal(&anyhow::Error::new(LeaseRenewal)));
        let failed_cleanup =
            anyhow::Error::new(LeaseRenewal).context("relay Geneva terminal cleanup: refused");
        assert!(!is_clean_renewal(&failed_cleanup));
        assert!(!is_clean_renewal(&anyhow::anyhow!("other failure")));
    }

    /// The installed drop-in restarts renewal boundaries. Renewal of a lease
    /// of 20 s or more must stay below its start limit, while a refusal loop
    /// (one start per `RestartSec`) must reach it.
    #[test]
    fn installed_start_limit_admits_renewal_and_stops_refusal_loops() {
        let unit = include_str!("../../../packaging/systemd/25-relay-geneva-profile.conf");
        let value = |key: &str| -> u64 {
            let mut found = unit
                .lines()
                .filter_map(|line| line.strip_prefix(key)?.strip_prefix('='))
                .map(|v| v.trim().parse::<u64>().unwrap());
            let value = found.next().expect(key);
            assert!(found.next().is_none(), "{key} set once");
            value
        };
        let (window, burst, restart) = (
            value("StartLimitIntervalSec"),
            value("StartLimitBurst"),
            value("RestartSec"),
        );
        assert!(unit.lines().any(|line| line == "Restart=on-failure"));
        for lease in [20, 24, 60, 900, 3600] {
            let lease = Duration::from_secs(lease);
            let cycle = (lease - renewal_margin(lease)).as_secs() + restart;
            assert!(window / cycle < burst, "lease {lease:?}: cycle {cycle}s");
        }
        // A start that fails at once still waits RestartSec plus a short
        // ExecStartPre chain; even at 5 s per start the limit is reached.
        assert!(window / (restart + 2) >= burst);
    }
}
