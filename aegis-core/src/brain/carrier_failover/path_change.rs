//! A change of the local path lifts the rests its own failed dials started.
//!
//! When the client's address, interface or gateway changes, the dials made
//! on the old or a half-built path fail for that reason alone. A rest they
//! started says nothing about the carrier and would steer the next sessions
//! away from it on a network where it works. Rests begun within the given
//! window before the change are lifted; older ones, and memory loaded from
//! disk, stay.
use super::{Breaker, CarrierFailover};
use std::time::{Duration, Instant};

impl CarrierFailover {
    /// Lift every rest opened in this process within `window` before `now`.
    /// The escalation step that rest added is taken back. Returns how many.
    pub fn path_changed(&mut self, now: Instant, window: Duration) -> usize {
        let mut lifted = 0;
        for network in &mut self.networks {
            for breaker in &mut network.breakers {
                let recent = breaker
                    .opened_at
                    .is_some_and(|opened| now.saturating_duration_since(opened) <= window);
                if recent && breaker.open_until.is_some() {
                    *breaker = Breaker {
                        level: breaker.level.saturating_sub(1),
                        ..Breaker::default()
                    };
                    lifted += 1;
                }
            }
        }
        lifted
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;

    #[test]
    fn a_path_change_lifts_only_the_rests_it_caused() {
        let mut brain = CarrierFailover::new(
            CarrierFailoverSettings {
                base_cooldown_ms: 60_000,
                max_cooldown_ms: 600_000,
                ..Default::default()
            },
            2,
        )
        .unwrap();
        let net = NetworkKey::UNKNOWN;
        let start = Instant::now();
        let failed = CarrierOutcome::Failed(CarrierSignal::DialRefused);
        brain.record(net, 0, failed, start);
        let later = start + Duration::from_secs(40);
        brain.record(net, 1, failed, later);
        assert!(matches!(
            brain.state(net, 1, later),
            CarrierState::Cooling { .. }
        ));
        let change = later + Duration::from_secs(2);
        assert_eq!(brain.path_changed(change, Duration::from_secs(30)), 1);
        assert_eq!(brain.state(net, 1, change), CarrierState::Closed);
        assert!(matches!(
            brain.state(net, 0, change),
            CarrierState::Cooling { .. }
        ));
        // The lifted rest's escalation is gone: the next failure rests the base time.
        let transitions = brain.record(net, 1, failed, change);
        assert!(transitions.iter().any(|t| matches!(
            t,
            CarrierTransition::CooldownStarted { cooldown, .. } if *cooldown == Duration::from_secs(60)
        )));
        assert_eq!(brain.path_changed(change, Duration::from_secs(30)), 1);
        assert_eq!(brain.path_changed(change, Duration::from_secs(30)), 0);
    }
}
