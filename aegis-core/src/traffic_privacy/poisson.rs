//! Opt-in exponential pacing proposals with a public finite gap bound.
//! This is not a covert timing codebook or a Poisson cover-law guarantee.
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{io, time::Duration};

const UNIFORM_GRID_POINTS: u64 = 1 << 52;
/// Fixed public admission policy: at most one tail refusal per million
/// two-direction sessions, using a conservative union bound, not field data.
pub const SESSION_TAIL_BUDGET_PPM: u32 = 1;
/// Declared finite reliability floor for every scalar profile (audit finding
/// 36): the smallest public wire session, one frame plus the reserved
/// exhaustion proposal in each direction, must fit the tail budget. Longer
/// sessions are admitted separately by `validate_wire_session`.
pub const MIN_SESSION_PROPOSALS: u64 = 4;

#[derive(Clone, Debug, Serialize)]
pub struct SessionTailRisk {
    pub proposal_count: u64,
    pub refusing_grid_points: u64,
    pub uniform_grid_points: u64,
    pub per_proposal_refusal_probability: f64,
    /// Conditional independent-proposal model, not measured availability.
    pub session_refusal_probability: f64,
    pub session_refusal_union_bound: f64,
    pub availability_budget_ppm: u32,
    /// Decided with checked integer arithmetic, not a rounded float comparison.
    pub within_budget: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoissonPacing {
    /// Caller-declared experimental mean, not inferred from a traffic average.
    pub mean_interval_us: u64,
    /// Tail proposals refuse the owned stream; never clamp, resample or fallback.
    pub max_gap_us: u64,
}
impl PoissonPacing {
    /// Scalar/sampler admission: the public ranges plus the declared
    /// minimum-session criterion. `max_gap == mean` refuses about exp(-1) of
    /// proposals and is inadmissible here, before any proposal is drawn.
    /// Session owners must additionally admit their complete public proposal
    /// bound with `validate_wire_session`.
    pub fn validate(&self) -> io::Result<()> {
        self.validate_range()?;
        if !self.within_tail_budget(MIN_SESSION_PROPOSALS) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "exponential pacing gap bound refuses the minimum session beyond the public availability budget",
            ));
        }
        Ok(())
    }

    fn validate_range(&self) -> io::Result<()> {
        if !(1_000..=1_000_000).contains(&self.mean_interval_us)
            || !(self.mean_interval_us..=1_000_000).contains(&self.max_gap_us)
        {
            return Err(invalid());
        }
        Ok(())
    }

    /// The sampler's own cutoff on its finite grid (see `next_gap`).
    fn refuses_numerator(&self, numerator: u64) -> bool {
        let uniform = numerator as f64 / (UNIFORM_GRID_POINTS + 1) as f64;
        let nanos = -uniform.ln() * self.mean_interval_us as f64 * 1_000.0;
        !nanos.is_finite() || nanos > self.max_gap_us as f64 * 1_000.0
    }

    /// Exactly `session_tail_risk(n).within_budget` in constant time.
    /// Refusing numerators form a prefix `1..=k`, so the integer budget
    /// `n * k * 10^6 <= 2^52 * ppm` holds iff the first numerator past
    /// `floor(2^52 * ppm / (n * 10^6))` is not refused.
    fn within_tail_budget(&self, proposal_count: u64) -> bool {
        debug_assert!(proposal_count > 0);
        let limit = u128::from(UNIFORM_GRID_POINTS) * u128::from(SESSION_TAIL_BUDGET_PPM)
            / (u128::from(proposal_count.max(1)) * 1_000_000);
        // limit < 2^52: the next numerator is an actual sampler grid point.
        !self.refuses_numerator(limit as u64 + 1)
    }
    pub fn max_gap(&self) -> Duration {
        Duration::from_micros(self.max_gap_us)
    }

    /// Diagnose the existing finite-grid sampler, including its floating
    /// comparison at the cutoff. No continuous-tail approximation is used to
    /// admit a profile, and no random proposal is drawn here. Profiles inside
    /// the public ranges are reported even when admission would refuse them.
    pub fn session_tail_risk(&self, proposal_count: u64) -> io::Result<SessionTailRisk> {
        self.validate_range()?;
        if proposal_count == 0 {
            return Err(invalid());
        }
        let refuses = |numerator: u64| self.refuses_numerator(numerator);
        // Refusing numerators form a prefix. The sentinels are not sampled.
        let (mut low, mut high) = (0, UNIFORM_GRID_POINTS + 1);
        while high - low > 1 {
            let mid = low + (high - low) / 2;
            if refuses(mid) {
                low = mid;
            } else {
                high = mid;
            }
        }
        let probability = low as f64 / UNIFORM_GRID_POINTS as f64;
        let session_probability = if low == 0 {
            0.0
        } else {
            -((proposal_count as f64) * (-probability).ln_1p()).exp_m1()
        };
        // n*k/2^52 <= 1/1_000_000. Overflow is refusal, never saturation
        // into an admitted profile. This bound does not need independence.
        let within_budget = u128::from(proposal_count)
            .checked_mul(u128::from(low))
            .and_then(|n| n.checked_mul(1_000_000))
            .is_some_and(|n| {
                n <= u128::from(UNIFORM_GRID_POINTS) * u128::from(SESSION_TAIL_BUDGET_PPM)
            });
        Ok(SessionTailRisk {
            proposal_count,
            refusing_grid_points: low,
            uniform_grid_points: UNIFORM_GRID_POINTS,
            per_proposal_refusal_probability: probability,
            session_refusal_probability: session_probability,
            session_refusal_union_bound: (proposal_count as f64 * probability).min(1.0),
            availability_budget_ppm: SESSION_TAIL_BUDGET_PPM,
            within_budget,
        })
    }

    /// The wire budget declares maximum frames per direction, including END.
    /// Reserve one extra proposal for exhaustion after a final non-END write,
    /// then both encoders. Lifetime can only reduce this public bound; never
    /// estimate it as session_timeout / mean or reset it on retry.
    pub fn wire_session_tail_risk(
        &self,
        payload_bytes: usize,
        max_wire_bytes: u64,
    ) -> io::Result<SessionTailRisk> {
        if !(1..=4096).contains(&payload_bytes) {
            return Err(invalid());
        }
        let frame_bytes = (payload_bytes + 2) as u64;
        if max_wire_bytes < frame_bytes {
            return Err(invalid());
        }
        let proposals = (max_wire_bytes / frame_bytes)
            .checked_add(1)
            .and_then(|n| n.checked_mul(2))
            .ok_or_else(invalid)?;
        self.session_tail_risk(proposals)
    }

    pub fn validate_wire_session(
        &self,
        payload_bytes: usize,
        max_wire_bytes: u64,
    ) -> io::Result<SessionTailRisk> {
        self.validate()?;
        let risk = self.wire_session_tail_risk(payload_bytes, max_wire_bytes)?;
        if !risk.within_budget {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "exponential pacing session tail refusal exceeds public availability budget",
            ));
        }
        Ok(risk)
    }
    /// Quantized inverse-CDF proposal. The finite uniform grid and timer
    /// resolution are explicit; accepted sessions do not retain an exact
    /// unconditioned Poisson law after tail/lifetime/error admission.
    pub fn next_gap<R: RngCore + CryptoRng>(&self, rng: &mut R) -> io::Result<Duration> {
        self.validate()?;
        let mut bytes = [0; 8];
        rng.try_fill_bytes(&mut bytes)
            .map_err(|_| io::Error::other("pacing entropy unavailable"))?;
        // 52 bits ensure both endpoints are strictly inside (0,1) in f64.
        let numerator = (u64::from_le_bytes(bytes) >> 12) + 1;
        let uniform = numerator as f64 / ((1u64 << 52) + 1) as f64;
        let nanos = -uniform.ln() * self.mean_interval_us as f64 * 1_000.0;
        if !nanos.is_finite() || nanos > self.max_gap_us as f64 * 1_000.0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "pacing proposal exceeds public gap bound",
            ));
        }
        // At most one nanosecond quantization, not a tail clamp.
        Ok(Duration::from_nanos(nanos.ceil().max(1.0) as u64))
    }
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid exponential pacing profile",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, SeedableRng};
    #[test]
    fn proposals_are_positive_variable_and_finite() {
        let p = PoissonPacing {
            mean_interval_us: 1_000,
            max_gap_us: 1_000_000,
        };
        let mut r = StdRng::seed_from_u64(21);
        let gaps: Vec<_> = (0..64).map(|_| p.next_gap(&mut r).unwrap()).collect();
        assert!(gaps.iter().all(|g| !g.is_zero() && *g <= p.max_gap()));
        assert!(gaps.windows(2).any(|p| p[0] != p[1]));
    }
    struct Low;
    impl RngCore for Low {
        fn next_u32(&mut self) -> u32 {
            panic!("infallible RNG forbidden")
        }
        fn next_u64(&mut self) -> u64 {
            panic!("infallible RNG forbidden")
        }
        fn fill_bytes(&mut self, _: &mut [u8]) {
            panic!("infallible RNG forbidden")
        }
        fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), rand::Error> {
            bytes.fill(0);
            Ok(())
        }
    }
    impl CryptoRng for Low {}

    struct AtGrid(u64);
    impl RngCore for AtGrid {
        fn next_u32(&mut self) -> u32 {
            panic!("infallible RNG forbidden")
        }
        fn next_u64(&mut self) -> u64 {
            panic!("infallible RNG forbidden")
        }
        fn fill_bytes(&mut self, _: &mut [u8]) {
            panic!("infallible RNG forbidden")
        }
        fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), rand::Error> {
            bytes.copy_from_slice(&((self.0 - 1) << 12).to_le_bytes());
            Ok(())
        }
    }
    impl CryptoRng for AtGrid {}

    #[test]
    fn session_tail_diagnostic_matches_sampler_cutoff_and_integer_budget() {
        let pacing = PoissonPacing {
            mean_interval_us: 1000,
            max_gap_us: 20000,
        };
        let risk = pacing.session_tail_risk(1).unwrap();
        assert!(
            (risk.per_proposal_refusal_probability - (-20.0_f64).exp()).abs()
                <= 1.0 / UNIFORM_GRID_POINTS as f64
        );
        assert_eq!(
            pacing
                .next_gap(&mut AtGrid(risk.refusing_grid_points))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(pacing
            .next_gap(&mut AtGrid(risk.refusing_grid_points + 1))
            .is_ok());
        let limit = UNIFORM_GRID_POINTS / (risk.refusing_grid_points * 1_000_000);
        assert!(pacing.session_tail_risk(limit).unwrap().within_budget);
        assert!(!pacing.session_tail_risk(limit + 1).unwrap().within_budget);
        let overflow = pacing.session_tail_risk(u64::MAX).unwrap();
        assert!(!overflow.within_budget);
        assert_eq!(overflow.session_refusal_probability, 1.0);
        assert!(pacing.session_tail_risk(0).is_err());
    }

    #[test]
    fn session_risk_counts_both_directions_and_exhaustion_proposals() {
        let pacing = PoissonPacing {
            mean_interval_us: 1000,
            max_gap_us: 20000,
        };
        let short = pacing.validate_wire_session(64, 66 * 100).unwrap();
        assert_eq!(short.proposal_count, 202);
        assert!(
            !pacing
                .wire_session_tail_risk(64, 100_000_000)
                .unwrap()
                .within_budget
        );
        assert!(pacing.validate_wire_session(64, 100_000_000).is_err());
        assert!(pacing.wire_session_tail_risk(0, 100).is_err());
        assert!(pacing.wire_session_tail_risk(64, 65).is_err());
    }

    #[test]
    fn legacy_pacing_serialization_and_quantized_draw_are_unchanged() {
        let legacy = br#"{"mean_interval_us":1000,"max_gap_us":1000000}"#;
        let pacing: PoissonPacing = serde_json::from_slice(legacy).unwrap();
        let risk = pacing.validate_wire_session(64, u64::MAX).unwrap();
        assert_eq!(risk.refusing_grid_points, 0);
        assert_eq!(risk.session_refusal_probability, 0.0);
        assert_eq!(serde_json::to_vec(&pacing).unwrap(), legacy);
        assert_eq!(
            pacing
                .next_gap(&mut AtGrid(UNIFORM_GRID_POINTS / 2))
                .unwrap(),
            Duration::from_nanos(693148)
        );
    }
    #[test]
    fn extreme_tail_is_refusal_without_clamping_or_resampling() {
        // max_gap == mean is now refused at admission (finding 36); keep an
        // admitted profile whose bound the lowest grid draw (~36 ms) exceeds.
        let p = PoissonPacing {
            mean_interval_us: 1_000,
            max_gap_us: 20_000,
        };
        p.validate().unwrap();
        assert_eq!(
            p.next_gap(&mut Low).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    /// Audit finding 36: `max_gap == mean` refuses about exp(-1) of proposals,
    /// so ten proposals contain a terminal refusal with ~98.98% probability.
    /// The scalar profile admission must refuse it before any proposal.
    #[test]
    fn equal_mean_and_gap_profile_is_refused_before_any_proposal() {
        let p = PoissonPacing {
            mean_interval_us: 1_000,
            max_gap_us: 1_000,
        };
        let risk = p.session_tail_risk(10).unwrap();
        assert!((risk.per_proposal_refusal_probability - (-1.0_f64).exp()).abs() < 1e-9);
        assert!(risk.session_refusal_probability > 0.989);
        assert!(!risk.within_budget);
        assert_eq!(
            p.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        // The median grid draw is a short in-bound gap; admission, not the
        // tail refusal, must stop this profile.
        assert_eq!(
            p.next_gap(&mut AtGrid(UNIFORM_GRID_POINTS / 2))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    /// The declared finite criterion: a scalar profile is admitted only if
    /// the smallest wire session (one frame plus one exhaustion proposal per
    /// direction, four proposals) is within the public tail budget. The
    /// sampler cutoff decides this on the same finite grid; no continuous
    /// approximation, clamp or resample is involved.
    #[test]
    fn scalar_admission_equals_minimum_wire_session_tail_budget() {
        let minimum = 4;
        let (mut admitted, mut refused) = (0, 0);
        for mean in [
            1_000u64, 1_001, 2_500, 33_333, 65_000, 65_800, 66_000, 1_000_000,
        ] {
            for factor_milli in [1_000u64, 10_000, 15_000, 15_201, 15_202, 15_300, 20_000] {
                let max_gap_us = mean * factor_milli / 1_000;
                if max_gap_us > 1_000_000 {
                    continue;
                }
                let p = PoissonPacing {
                    mean_interval_us: mean,
                    max_gap_us,
                };
                let in_budget = p.session_tail_risk(minimum).unwrap().within_budget;
                assert_eq!(p.validate().is_ok(), in_budget, "{p:?}");
                // payload 64 + 2 framing bytes: one frame per direction.
                assert_eq!(p.validate_wire_session(64, 66).is_ok(), in_budget, "{p:?}");
                assert_eq!(
                    p.wire_session_tail_risk(64, 66).unwrap().proposal_count,
                    minimum
                );
                if in_budget {
                    admitted += 1;
                } else {
                    refused += 1;
                }
            }
        }
        assert!(admitted > 0 && refused > 0);
        // ln(4 * 10^6) = 15.2018...: the exact integer-grid boundary.
        let below = PoissonPacing {
            mean_interval_us: 1_000,
            max_gap_us: 15_201,
        };
        let at = PoissonPacing {
            mean_interval_us: 1_000,
            max_gap_us: 15_202,
        };
        assert!(below.validate().is_err());
        assert!(at.validate().is_ok());
        assert!(!below.session_tail_risk(minimum).unwrap().within_budget);
        assert!(at.session_tail_risk(minimum).unwrap().within_budget);
        // Diagnostics still report an inadmissible profile instead of hiding it.
        assert!(below.wire_session_tail_risk(64, 66).is_ok());
    }

    struct Broken;
    impl RngCore for Broken {
        fn next_u32(&mut self) -> u32 {
            panic!("infallible RNG forbidden")
        }
        fn next_u64(&mut self) -> u64 {
            panic!("infallible RNG forbidden")
        }
        fn fill_bytes(&mut self, _: &mut [u8]) {
            panic!("infallible RNG forbidden")
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand::Error> {
            Err(rand::Error::new(io::Error::other(
                "controlled entropy failure",
            )))
        }
    }
    impl CryptoRng for Broken {}
    #[test]
    fn entropy_failure_is_terminal_without_deterministic_fallback() {
        let p = PoissonPacing {
            mean_interval_us: 1_000,
            max_gap_us: 1_000_000,
        };
        assert_eq!(
            p.next_gap(&mut Broken).unwrap_err().kind(),
            io::ErrorKind::Other
        );
    }
    #[test]
    fn invalid_rate_and_gap_contract_refuses() {
        for p in [
            PoissonPacing {
                mean_interval_us: 0,
                max_gap_us: 1_000,
            },
            PoissonPacing {
                mean_interval_us: 1_000,
                max_gap_us: 999,
            },
            PoissonPacing {
                mean_interval_us: 1_000,
                max_gap_us: 1_000_001,
            },
        ] {
            assert!(p.validate().is_err());
        }
    }
}
