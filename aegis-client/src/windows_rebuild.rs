//! The Windows tunnel's start and rebuild loop.
//!
//! A network change rebuilds the tunnel in the same process. Until the new
//! path is up an attempt may fail for the network itself: no physical route
//! to a relay, a relay that cannot answer yet, an interface still coming up.
//! Those failures are retried with the persistent block in force, so the
//! service never exits for them and SCM never restarts it with its 1, 5 and
//! 15 second delays. The first start still reports its failure.
//!
//! An answer that no wait for the network changes ends the loop even while
//! rebuilding: an expired, revoked or rejected device, or a session its
//! identity owner stopped. Review 2026-12-12: an expired certificate met
//! during a rebuild was retried every second with the network closed.
use std::time::Duration;

pub(crate) mod wake;

/// How an attempt ended.
pub(crate) enum Next {
    Done,
    Rebuild,
    Fatal(anyhow::Error),
}

/// Runs `attempt` until it is done or fails for good. `rebuilt` runs after
/// an attempt that ended for a network change, `waits` after a rebuild
/// attempt that failed for the network, and `pause` between attempts.
pub(crate) fn run(
    mut attempt: impl FnMut() -> anyhow::Result<Next>,
    mut rebuilt: impl FnMut(),
    mut waits: impl FnMut(&anyhow::Error, Duration),
    mut pause: impl FnMut(Duration),
) -> anyhow::Result<()> {
    let mut rebuilding = false;
    let mut retry = Duration::ZERO;
    loop {
        match attempt() {
            Ok(Next::Done) => return Ok(()),
            Ok(Next::Fatal(error)) => return Err(error),
            Ok(Next::Rebuild) => {
                rebuilding = true;
                retry = Duration::ZERO;
                rebuilt();
            }
            Err(error) if rebuilding && !ends_rebuild(&error) => {
                retry = rebuild_retry(retry);
                waits(&error, retry);
            }
            Err(error) => return Err(error),
        }
        pause(if rebuilding && retry.is_zero() {
            Duration::from_millis(100)
        } else {
            retry
        });
    }
}

/// Whether `error` is an answer about this device or session rather than
/// about the network.
pub(crate) fn ends_rebuild(error: &anyhow::Error) -> bool {
    use aegis_client::device_certificate_status::DeviceRefusal;
    matches!(
        crate::relay::device_authorization::refusal(error),
        Some(DeviceRefusal::Expired | DeviceRefusal::Revoked | DeviceRefusal::Rejected)
    ) || matches!(
        aegis_client::runtime_errors::anyhow_error_kind_code(error),
        Some("device_certificate_expired" | "device_certificate_renewed")
    )
}

/// The pause before the next rebuild attempt: 250 ms, doubling to 1 s.
fn rebuild_retry(last: Duration) -> Duration {
    if last.is_zero() {
        Duration::from_millis(250)
    } else {
        (last * 2).min(Duration::from_secs(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// Runs the loop over scripted attempt results; returns its result,
    /// how many attempts ran, and the pauses between them.
    fn script(results: Vec<anyhow::Result<Next>>) -> (anyhow::Result<()>, usize, Vec<u128>) {
        let mut results = VecDeque::from(results);
        let mut attempts = 0;
        let mut pauses = vec![];
        let result = run(
            || {
                attempts += 1;
                results.pop_front().expect("no attempt past the script")
            },
            || {},
            |_, _| {},
            |pause| pauses.push(pause.as_millis()),
        );
        (result, attempts, pauses)
    }

    fn expired() -> anyhow::Error {
        crate::device_renewal::session_stop_error(crate::device_renewal::CERTIFICATE_EXPIRED)
    }

    #[test]
    fn an_expired_certificate_during_a_rebuild_ends_the_session() {
        let (result, attempts, _) = script(vec![Ok(Next::Rebuild), Err(expired()), Ok(Next::Done)]);
        let error = result.expect_err("the expiry ends the loop");
        assert_eq!(
            aegis_client::runtime_errors::anyhow_error_kind_code(&error),
            Some("device_certificate_expired")
        );
        assert_eq!(attempts, 2, "no third attempt after the expiry");
    }

    #[test]
    fn a_refused_device_during_a_rebuild_ends_the_session() {
        use aegis_client::device_certificate_status::DeviceRefusal;
        for refusal in [
            DeviceRefusal::Revoked,
            DeviceRefusal::Rejected,
            DeviceRefusal::Expired,
        ] {
            let (result, attempts, _) = script(vec![
                Ok(Next::Rebuild),
                Err(anyhow::Error::new(refusal).context("start the tunnel")),
                Ok(Next::Done),
            ]);
            assert!(result.is_err(), "{refusal:?}");
            assert_eq!(attempts, 2, "{refusal:?}");
        }
    }

    #[test]
    fn a_network_failure_during_a_rebuild_waits_and_retries() {
        let (result, attempts, pauses) = script(vec![
            Ok(Next::Rebuild),
            Err(anyhow::anyhow!("no physical route to the relay")),
            Err(anyhow::anyhow!("relay does not answer yet")),
            Ok(Next::Done),
        ]);
        assert!(result.is_ok());
        assert_eq!(attempts, 4);
        assert_eq!(pauses, [100, 250, 500]);
    }

    #[test]
    fn the_first_start_reports_any_failure() {
        let (result, attempts, _) = script(vec![Err(anyhow::anyhow!("no route")), Ok(Next::Done)]);
        assert!(result.is_err());
        assert_eq!(attempts, 1);
    }

    #[test]
    fn a_rebuild_waits_250_ms_doubling_to_1_s() {
        let mut retry = Duration::ZERO;
        let mut seen = vec![];
        for _ in 0..7 {
            retry = rebuild_retry(retry);
            seen.push(retry.as_millis());
        }
        assert_eq!(seen, [250, 500, 1000, 1000, 1000, 1000, 1000]);
    }
}
