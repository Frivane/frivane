//! Bounded offline suitability diagnostics using the production iMEC codec.
//! Random masked-byte experiments are not AEAD, installed delivery or H0 calibration.
use aegis_core::traffic_privacy::{
    cover_control::CoverModel,
    general_coupling::{ConditionalCoverSettings, FiniteDistribution, GeneralCoverByteCodec},
};
use rand::{rngs::OsRng, CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    io,
    time::{Duration, Instant},
};

const MAX_WORK: usize = 8_388_608;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CoverAnalysisInput {
    pub schema_version: u8,
    pub tokens: Vec<Vec<u8>>,
    pub model: CoverLaw,
    pub capacity: usize,
    pub horizon: usize,
    pub io_timeout_ms: u64,
    pub attempts: usize,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CoverLaw {
    Memoryless { weights: Vec<u64> },
    Conditional { settings: ConditionalCoverSettings },
}

#[derive(Debug, Serialize)]
pub struct ExactReference {
    pub scope: &'static str,
    pub cases: usize,
    pub passed: usize,
}

#[derive(Debug, Serialize)]
pub struct CoverAnalysisReport {
    pub schema: &'static str,
    pub scope: &'static str,
    pub profile_descriptor_sha256: String,
    pub model_origin: &'static str,
    pub capacity_bytes: usize,
    pub masked_record_bytes: usize,
    pub fixed_horizon: usize,
    pub admitted_work_units: usize,
    pub attempts: usize,
    pub decoded_attempts: usize,
    pub unresolved_failures: usize,
    pub arithmetic_failures: usize,
    pub entropy_failures: usize,
    pub mismatch_failures: usize,
    pub other_failures: usize,
    pub empirical_success_fraction: f64,
    pub empirical_status: &'static str,
    pub encoded_records: usize,
    pub encoded_wire_bytes: usize,
    pub fixed_record_wire_bytes: usize,
    pub fixed_wire_expansion_per_payload_byte: f64,
    pub observed_wire_bytes_per_attempted_payload_byte: f64,
    pub encode_elapsed_ns: u64,
    pub decode_elapsed_ns: u64,
    pub timing_scope: &'static str,
    pub exact_reference: ExactReference,
    pub delivery_ready: bool,
    pub population_guarantee: bool,
    pub h0_calibration_verified: bool,
    pub installed_runtime: bool,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "cover analysis schema or finite work budget rejected",
    )
}

fn prepare(
    input: &CoverAnalysisInput,
) -> io::Result<(CoverModel, GeneralCoverByteCodec, usize, bool)> {
    let alphabet = input.tokens.len();
    if input.schema_version != 1
        || !(1..=128).contains(&input.attempts)
        || !(1..=256).contains(&input.capacity)
        || !(1..=4096).contains(&input.horizon)
        || !(1..=256).contains(&alphabet)
        || !(1..=30_000).contains(&input.io_timeout_ms)
        || input
            .tokens
            .iter()
            .any(|token| !(1..=32).contains(&token.len()))
    {
        return Err(invalid());
    }
    // Charge both encode and decode for every declared attempt, even if it fails.
    // The fixed reference suite below has an additional constant 256 cases.
    let work = (input.capacity + 18 + alphabet)
        .checked_mul(input.horizon)
        .and_then(|n| n.checked_mul(input.attempts))
        .and_then(|n| n.checked_mul(2))
        .filter(|n| *n <= MAX_WORK)
        .ok_or_else(invalid)?;
    let timeout = Duration::from_millis(input.io_timeout_ms);
    let (profile, codec, no_information) = match &input.model {
        CoverLaw::Memoryless { weights } => {
            if weights.len() != alphabet {
                return Err(invalid());
            }
            let profile = CoverModel::new_general(
                input.tokens.clone(),
                weights.clone(),
                input.capacity,
                input.horizon,
                timeout,
            )?;
            let codec = GeneralCoverByteCodec::new(
                FiniteDistribution::new(weights.clone())?,
                input.capacity + 18,
                input.horizon,
            )?;
            (
                profile,
                codec,
                weights.iter().filter(|w| **w != 0).count() == 1,
            )
        }
        CoverLaw::Conditional { settings } => {
            // No clone or codec work on an unbounded conditional table.
            if !(1..=16).contains(&settings.state_weights.len())
                || settings.next_states.len() != settings.state_weights.len()
                || settings
                    .state_weights
                    .iter()
                    .any(|row| row.len() != alphabet)
                || settings.next_states.iter().any(|row| row.len() != alphabet)
            {
                return Err(invalid());
            }
            let profile = CoverModel::new_general_conditional(
                input.tokens.clone(),
                settings.clone(),
                input.capacity,
                input.horizon,
                timeout,
            )?;
            let codec = GeneralCoverByteCodec::new_conditional(
                settings.clone(),
                input.capacity + 18,
                input.horizon,
            )?;
            let no_information = settings
                .state_weights
                .iter()
                .all(|row| row.iter().filter(|w| **w != 0).count() == 1);
            (profile, codec, no_information)
        }
    };
    Ok((profile, codec, work, no_information))
}

fn exact_reference() -> io::Result<ExactReference> {
    // Exhaustive one-byte identity decoding under a uniform 256-symbol cover.
    // This is an exact finite fixture, not a statistical series of operator trials.
    let codec = GeneralCoverByteCodec::new(FiniteDistribution::new(vec![1; 256])?, 1, 1)?;
    for symbol in 0..256 {
        if codec.decode(&[symbol])? != [symbol as u8] {
            return Err(io::Error::other("exact small codec reference mismatch"));
        }
    }
    Ok(ExactReference {
        scope: "exhaustive uniform one-byte decode fixture only",
        cases: 256,
        passed: 256,
    })
}

fn elapsed_ns(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

fn failure(report: &mut CoverAnalysisReport, error: &io::Error, decoding: bool) {
    match error.kind() {
        io::ErrorKind::InvalidInput => report.arithmetic_failures += 1,
        io::ErrorKind::InvalidData if decoding => report.unresolved_failures += 1,
        io::ErrorKind::Other if !decoding => report.entropy_failures += 1,
        _ => report.other_failures += 1,
    }
}

pub fn analyze(input: CoverAnalysisInput) -> io::Result<CoverAnalysisReport> {
    analyze_with_rng(input, &mut OsRng)
}

fn analyze_with_rng<R: RngCore + CryptoRng>(
    input: CoverAnalysisInput,
    rng: &mut R,
) -> io::Result<CoverAnalysisReport> {
    let (profile, codec, work, no_information) = prepare(&input)?;
    let mut report = CoverAnalysisReport {
        schema: "aegis_cover_profile_analysis_v1",
        scope: "offline empirical codec suitability; not a theorem, transport or population guarantee",
        profile_descriptor_sha256: profile.descriptor_sha256().iter().map(|byte| format!("{byte:02x}")).collect(),
        model_origin: "operator_declared_only_not_h0_calibration",
        capacity_bytes: input.capacity, masked_record_bytes: profile.pad_bytes(), fixed_horizon: input.horizon,
        admitted_work_units: work, attempts: input.attempts,
        decoded_attempts: 0, unresolved_failures: 0, arithmetic_failures: 0, entropy_failures: 0,
        mismatch_failures: 0, other_failures: 0, empirical_success_fraction: 0.0,
        empirical_status: "failures_observed", encoded_records: 0, encoded_wire_bytes: 0,
        fixed_record_wire_bytes: profile.wire_bytes(),
        fixed_wire_expansion_per_payload_byte: profile.wire_bytes() as f64 / input.capacity as f64,
        observed_wire_bytes_per_attempted_payload_byte: 0.0, encode_elapsed_ns: 0, decode_elapsed_ns: 0,
        timing_scope: "aggregate local wall time inside codec calls; excludes input generation, model preparation and references; not network latency",
        exact_reference: exact_reference()?, delivery_ready: false, population_guarantee: false,
        h0_calibration_verified: false, installed_runtime: false,
    };
    for _ in 0..input.attempts {
        // Fresh uniformly sampled bytes over the entire capacity + framing + tag.
        // No plaintext, key material, transcripts or generated messages are reported.
        let mut masked = vec![0; profile.pad_bytes()];
        if rng.try_fill_bytes(&mut masked).is_err() {
            report.entropy_failures += 1;
            continue;
        }
        let start = Instant::now();
        let encoded = codec.encode(&masked, rng);
        report.encode_elapsed_ns = report.encode_elapsed_ns.saturating_add(elapsed_ns(start));
        let symbols = match encoded {
            Ok(symbols) => symbols,
            Err(error) => {
                failure(&mut report, &error, false);
                continue;
            }
        };
        // Every completed encoding has the original public horizon, even unresolved.
        report.encoded_records += 1;
        report.encoded_wire_bytes += profile.wire_bytes();
        let start = Instant::now();
        let decoded = codec.decode(&symbols);
        report.decode_elapsed_ns = report.decode_elapsed_ns.saturating_add(elapsed_ns(start));
        match decoded {
            Ok(bytes) if bytes == masked => report.decoded_attempts += 1,
            Ok(_) => report.mismatch_failures += 1,
            Err(error) => failure(&mut report, &error, true),
        }
    }
    report.empirical_success_fraction = report.decoded_attempts as f64 / report.attempts as f64;
    report.observed_wire_bytes_per_attempted_payload_byte =
        report.encoded_wire_bytes as f64 / (report.attempts * input.capacity) as f64;
    report.empirical_status = if no_information {
        "no_information_model"
    } else if report.decoded_attempts == report.attempts {
        "all_attempts_decoded"
    } else {
        "failures_observed"
    };
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, SeedableRng};

    fn input() -> CoverAnalysisInput {
        CoverAnalysisInput {
            schema_version: 1,
            tokens: (0..=255).map(|b| vec![b]).collect(),
            model: CoverLaw::Memoryless {
                weights: vec![1; 256],
            },
            capacity: 1,
            horizon: 19,
            io_timeout_ms: 1000,
            attempts: 4,
        }
    }

    fn run(input: CoverAnalysisInput) -> CoverAnalysisReport {
        analyze_with_rng(input, &mut StdRng::seed_from_u64(27)).unwrap()
    }

    fn accounted(report: &CoverAnalysisReport) {
        assert_eq!(
            report.attempts,
            report.decoded_attempts
                + report.unresolved_failures
                + report.arithmetic_failures
                + report.entropy_failures
                + report.mismatch_failures
                + report.other_failures
        );
        assert_eq!(
            report.encoded_wire_bytes,
            report.encoded_records * report.fixed_record_wire_bytes
        );
        assert!(
            !report.delivery_ready
                && !report.population_guarantee
                && !report.h0_calibration_verified
        );
    }

    #[test]
    fn exact_reference_is_separate_from_empirical_attempts_and_descriptor_is_production_profile() {
        let request = input();
        let profile = CoverModel::new_general(
            request.tokens.clone(),
            vec![1; 256],
            1,
            19,
            Duration::from_secs(1),
        )
        .unwrap();
        let report = run(request.clone());
        accounted(&report);
        assert_eq!((report.attempts, report.decoded_attempts), (4, 4));
        assert_eq!(report.exact_reference.passed, 256);
        assert_eq!(report.exact_reference.cases, 256);
        assert_eq!(report.empirical_status, "all_attempts_decoded");
        assert_eq!(report.fixed_wire_expansion_per_payload_byte, 19.0);
        assert_eq!(report.encoded_wire_bytes, 76);
        assert_eq!(
            report.profile_descriptor_sha256,
            profile
                .descriptor_sha256()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let mut changed = request;
        changed.io_timeout_ms += 1;
        assert_ne!(
            run(changed).profile_descriptor_sha256,
            report.profile_descriptor_sha256
        );
        let json = serde_json::to_value(report).unwrap();
        assert!(json.get("tokens").is_none() && json.get("masked").is_none());
    }

    #[test]
    fn insufficient_horizon_keeps_all_failures_and_full_wire_expansion() {
        let mut request = input();
        request.horizon = 1;
        let report = run(request);
        accounted(&report);
        assert_eq!(report.unresolved_failures, 4);
        assert_eq!(report.encoded_records, 4);
        assert_eq!(report.encoded_wire_bytes, 4);
        assert_eq!(report.empirical_success_fraction, 0.0);
        assert_eq!(report.empirical_status, "failures_observed");
    }

    #[test]
    fn conditional_models_use_existing_codec_and_never_promote_zero_information() {
        let mut request = input();
        request.model = CoverLaw::Conditional {
            settings: ConditionalCoverSettings {
                initial_state: 0,
                state_weights: vec![vec![1; 256], vec![1; 256]],
                next_states: vec![vec![1; 256], vec![0; 256]],
            },
        };
        let report = run(request.clone());
        accounted(&report);
        assert_eq!(report.decoded_attempts, 4);
        if let CoverLaw::Conditional { settings } = &mut request.model {
            for row in &mut settings.state_weights {
                row.fill(0);
                row[0] = 1;
            }
        }
        let report = run(request);
        accounted(&report);
        assert_eq!(report.empirical_status, "no_information_model");
        assert_eq!(report.unresolved_failures, 4);
    }

    struct FailingEntropy {
        remaining: usize,
    }
    impl RngCore for FailingEntropy {
        fn next_u32(&mut self) -> u32 {
            panic!("infallible entropy forbidden")
        }
        fn next_u64(&mut self) -> u64 {
            panic!("infallible entropy forbidden")
        }
        fn fill_bytes(&mut self, _: &mut [u8]) {
            panic!("infallible entropy forbidden")
        }
        fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), rand::Error> {
            if self.remaining == 0 {
                return Err(rand::Error::new("controlled failure"));
            }
            self.remaining -= 1;
            bytes.fill(0x80);
            Ok(())
        }
    }
    impl CryptoRng for FailingEntropy {}

    #[test]
    fn input_and_encoder_entropy_failures_are_counted_without_retries_or_prefix_wire() {
        for remaining in [0, 1] {
            let report = analyze_with_rng(input(), &mut FailingEntropy { remaining }).unwrap();
            accounted(&report);
            assert_eq!(report.entropy_failures, 4);
            assert_eq!(report.encoded_records, 0);
            assert_eq!(report.encoded_wire_bytes, 0);
            assert_eq!(report.empirical_success_fraction, 0.0);
        }
    }

    #[test]
    fn admission_bounds_work_tables_and_profile_before_entropy() {
        for case in 0..9 {
            let mut request = input();
            match case {
                0 => request.attempts = 0,
                1 => request.attempts = 129,
                2 => request.capacity = 257,
                3 => request.horizon = 4097,
                4 => {
                    request.horizon = 4096;
                    request.attempts = 128;
                }
                5 => request.tokens[0] = vec![0; 33],
                6 => request.tokens[1] = request.tokens[0].clone(),
                7 => {
                    request.model = CoverLaw::Memoryless {
                        weights: vec![0; 256],
                    }
                }
                _ => {
                    request.model = CoverLaw::Conditional {
                        settings: ConditionalCoverSettings {
                            initial_state: 0,
                            state_weights: vec![vec![1; 256]; 17],
                            next_states: vec![vec![0; 256]; 17],
                        },
                    }
                }
            }
            assert_eq!(
                analyze_with_rng(request, &mut FailingEntropy { remaining: 0 })
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let mut value = serde_json::to_value(input()).unwrap();
        value["seed"] = serde_json::json!(7);
        assert!(serde_json::from_value::<CoverAnalysisInput>(value).is_err());
    }
}
