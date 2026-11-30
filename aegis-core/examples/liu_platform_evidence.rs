//! C-04 CI artifact gate. Diagnostics, not installed execution attestation.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{io, path::Path};

const PIN: &str = "de49e4feaa61b5d67d31cb9c269bb5456bd5a280b6c55c44e6ded00b8dc95351";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Certificate {
    iterations: usize,
    bits: [u64; 7],
    rigorous_interval_certificate: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    version: u8,
    scope: String,
    platform: String,
    arch: String,
    source: String,
    run: String,
    attempt: String,
    digest: String,
    profile: String,
    kernels: [Vec<u64>; 2],
    certificates: [Certificate; 2],
}

fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "incomplete or mismatched Liu platform evidence; investigate solver/libm, never alter kernels")
}

fn validate(receipts: &[Receipt], source: &str, run: &str, attempt: &str) -> io::Result<()> {
    validate_with_pin(receipts, source, run, attempt, PIN)
}

fn numerical_digest(r: &Receipt) -> String {
    let mut h = Sha256::new();
    h.update(b"AEGIS-Liu-two-exact-IEEE-kernels-v1\0");
    for (kernel, certificate) in r.kernels.iter().zip(&r.certificates) {
        for bits in kernel {
            h.update(bits.to_be_bytes());
        }
        h.update((certificate.iterations as u64).to_be_bytes());
        for bits in certificate.bits {
            h.update(bits.to_be_bytes());
        }
        h.update([u8::from(certificate.rigorous_interval_certificate)]);
    }
    hex::encode(h.finalize())
}

fn validate_with_pin(
    receipts: &[Receipt],
    source: &str,
    run: &str,
    attempt: &str,
    pin: &str,
) -> io::Result<()> {
    if receipts.len() != 3 || source.len() != 40 || run.is_empty() || attempt.is_empty() {
        return Err(refused());
    }
    let first = &receipts[0];
    for platform in ["linux", "windows", "macos"] {
        let mut matching = receipts.iter().filter(|r| r.platform == platform);
        let r = matching.next().ok_or_else(refused)?;
        if matching.next().is_some()
            || r.version != 1
            || r.scope != "fixed_model_source_fixture_only"
            || r.arch.is_empty()
            || r.source != source
            || r.run != run
            || r.attempt != attempt
            || r.digest != pin
            || numerical_digest(r) != r.digest
            || r.profile.len() != 64
            || r.profile != first.profile
            || r.kernels != first.kernels
            || r.kernels.iter().any(|k| k.len() != 8)
            || r.certificates != first.certificates
            || r.certificates
                .iter()
                .any(|c| c.rigorous_interval_certificate)
        {
            return Err(refused());
        }
    }
    Ok(())
}

fn gate(dir: &Path, source: &str, run: &str, attempt: &str) -> io::Result<()> {
    let mut receipts = Vec::new();
    for platform in ["linux", "windows", "macos"] {
        use std::io::Read;
        let mut bytes = Vec::new();
        std::fs::File::open(dir.join(format!("{platform}.json")))?
            .take(16_385)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 16_384 {
            return Err(refused());
        }
        let receipt: Receipt = serde_json::from_slice(&bytes).map_err(|_| refused())?;
        if receipt.platform != platform {
            return Err(refused());
        }
        receipts.push(receipt);
    }
    validate(&receipts, source, run, attempt)
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 5 || args[0] != "gate" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "gate DIR SOURCE RUN ATTEMPT",
        ));
    }
    gate(Path::new(&args[1]), &args[2], &args[3], &args[4])?;
    println!("Liu fixed-model Linux/Windows/Darwin bits agree; installed and mixed-reader acceptance remains open");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn receipts() -> Vec<Receipt> {
        ["linux", "windows", "macos"]
            .map(|platform| Receipt {
                version: 1,
                scope: "fixed_model_source_fixture_only".into(),
                platform: platform.into(),
                arch: "test".into(),
                source: "a".repeat(40),
                run: "1".into(),
                attempt: "1".into(),
                digest: PIN.into(),
                profile: "b".repeat(64),
                kernels: [vec![0; 8], vec![0; 8]],
                certificates: std::array::from_fn(|_| Certificate {
                    iterations: 2,
                    bits: [0; 7],
                    rigorous_interval_certificate: false,
                }),
            })
            .to_vec()
    }

    #[test]
    fn cross_platform_evidence_gate_refuses_missing_duplicate_stale_and_drift() {
        let mut good = receipts();
        let pin = numerical_digest(&good[0]);
        for r in &mut good {
            r.digest = pin.clone();
        }
        // Synthetic unit-test laws cannot pass the production frozen pin.
        assert!(validate(&good, &"a".repeat(40), "1", "1").is_err());
        let check = |r: &[Receipt]| validate_with_pin(r, &"a".repeat(40), "1", "1", &pin);
        assert!(check(&good).is_ok());
        for missing in 0..3 {
            let mut r = good.clone();
            r.remove(missing);
            assert!(check(&r).is_err());
        }
        for mutation in 0..8 {
            let mut r = good.clone();
            match mutation {
                0 => r[2] = r[0].clone(),
                1 => r[2].source = "c".repeat(40),
                2 => r[2].run = "2".into(),
                3 => r[2].attempt = "2".into(),
                4 => r[2].digest = "0".repeat(64),
                5 => r[2].kernels[1][0] ^= 1,
                6 => r[2].certificates[1].bits[0] ^= 1,
                _ => r[2].profile = "c".repeat(64),
            }
            assert!(check(&r).is_err(), "mutation {mutation}");
        }
        let mut forged = good.clone();
        for r in &mut forged {
            r.certificates[0].bits[0] ^= 1;
        }
        assert!(
            check(&forged).is_err(),
            "agreement alone cannot validate invented bits"
        );
    }

    #[test]
    fn empty_artifact_directory_cannot_pass() {
        let dir = tempfile::tempdir().unwrap();
        assert!(gate(dir.path(), &"a".repeat(40), "1", "1").is_err());
    }

    #[tokio::test]
    async fn real_fixture_bits_round_trip_through_gate_not_platform_execution() {
        use aegis_core::traffic_privacy::liu_channel::{prepare, LiuSettings};
        let settings: LiuSettings = serde_json::from_value(serde_json::json!({
            "class_weights":[1,3], "client_to_server_counts":[[3,1],[1,3]],
            "server_to_client_counts":[[3,1],[1,3]], "target_classes":[],
            "unmatched_traffic_class":1, "policy_ack_class":1,
            "distortion_microunits":125000, "optimizer_iterations":2000,
            "optimizer_gap_millibits":1, "optimizer_timeout_ms":3000,
            "buffer_bytes":1024, "wire_batch_bytes":1024, "max_wire_bytes":100000,
            "io_timeout_ms":300, "session_timeout_ms":3000, "max_queue_delay_ms":400000
        }))
        .unwrap();
        let p = prepare(
            settings,
            tokio::time::Instant::now() + std::time::Duration::from_secs(3),
        )
        .await
        .unwrap();
        let certificates = p.certificates().map(|c| Certificate {
            iterations: c.iterations,
            bits: [
                c.leakage_bits,
                c.expected_cost,
                c.cost_budget,
                c.smoothed_objective_bits,
                c.smoothed_lower_bound_bits,
                c.smoothing_bias_bound_bits,
                c.original_gap_bound_bits,
            ]
            .map(f64::to_bits),
            rigorous_interval_certificate: c.rigorous_interval_certificate,
        });
        let dir = tempfile::tempdir().unwrap();
        // MOCK platform labels in a temporary unit-test directory. This tests
        // the parser/hash reconstruction, never produces native CI evidence.
        for mut r in receipts() {
            r.digest = hex::encode(p.kernel_descriptor());
            r.profile = hex::encode(p.settings().descriptor().unwrap());
            r.kernels = [0, 1].map(|d| {
                p.probabilities(d)
                    .unwrap()
                    .iter()
                    .map(|v| v.to_bits())
                    .collect()
            });
            r.certificates = certificates.clone();
            std::fs::write(
                dir.path().join(format!("{}.json", r.platform)),
                serde_json::to_vec(&r).unwrap(),
            )
            .unwrap();
        }
        gate(dir.path(), &"a".repeat(40), "1", "1").unwrap();
        std::fs::remove_file(dir.path().join("windows.json")).unwrap();
        assert!(gate(dir.path(), &"a".repeat(40), "1", "1").is_err());
    }
}
