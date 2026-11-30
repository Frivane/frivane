use super::*;
use aegis_core::research_export::{ExportRow, SCHEMA, VERSION};

fn fixture() -> (Value, Value) {
    let settings = serde_json::json!({
        "payload_bytes": 8, "cadence_ms": 10, "buffer_bytes": 64,
        "max_wire_bytes": 1048576, "io_timeout_ms": 5,
        "session_timeout_ms": 5000, "max_queue_delay_ms": 500,
        "arrival_envelope": {"burst_bytes": 8,
            "arrival_rate_bytes_per_second": 64,
            "service_rate_bytes_per_second": 128, "service_latency_ns": 20000000}
    });
    let mut text = String::new();
    for (sequence, (time, boundary, offset, bytes)) in [
        (0, Boundary::Accepted, 0, 3),
        (1, Boundary::Accepted, 3, 5),
        (2, Boundary::Admitted, 0, 8),
        (3, Boundary::Flushed, 0, 4),
        (4, Boundary::Flushed, 4, 4),
    ]
    .into_iter()
    .enumerate()
    {
        text.push_str(
            &serde_json::to_string(&ExportRow {
                schema: SCHEMA.into(),
                version: VERSION,
                work: ResearchWork::NetworkCalculus,
                stream: 0,
                sequence: sequence as u64,
                monotonic_ns: time * 1_000_000,
                event: Event::Range {
                    boundary,
                    offset,
                    bytes,
                    residence_cap_ns: 500_000_000,
                },
            })
            .unwrap(),
        );
        text.push('\n');
    }
    text.push_str(
        &serde_json::to_string(&ExportRow {
            schema: SCHEMA.into(),
            version: VERSION,
            work: ResearchWork::NetworkCalculus,
            stream: 0,
            sequence: 5,
            monotonic_ns: 5_000_000,
            event: Event::End {
                outcome: Outcome::Complete,
                source_eof: true,
                pending: 0,
            },
        })
        .unwrap(),
    );
    text.push('\n');
    (settings, serde_json::json!({"export_jsonl": text}))
}

#[test]
fn local_proof_is_not_a_64_sample_or_internet_claim() {
    let (settings, data) = fixture();
    let proof = local_contract(&settings, &data).unwrap();
    assert_eq!(proof.admissions, 1);
    assert_eq!(proof.streams[0].bytes, 8);
    assert_eq!(proof.streams[0].max_original_residence_ns, 3_000_000);
    assert_eq!(proof.streams[0].peak_accepted_not_flushed, 8);
    assert!(!proof.conditional_bounds.guaranteed_service_verified);
    assert!(proof
        .requirements
        .contains(&"original_cap_enforcement_including_failure_and_cancellation_paths"));
    assert_eq!(check(&settings, &data), Err("insufficient_samples"));
    assert!(serde_json::to_value(proof).unwrap().get("pass").is_none());
}

#[test]
fn local_proof_refuses_forged_ranges_missing_population_and_reset_cap() {
    let (settings, data) = fixture();
    for mutation in 0..6 {
        let mut rows: Vec<Value> = data["export_jsonl"]
            .as_str()
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        match mutation {
            0 => rows[1]["event"]["offset"] = 2.into(),
            1 => {
                rows.remove(0);
                for (i, row) in rows.iter_mut().enumerate() {
                    row["sequence"] = i.into();
                }
            }
            2 => {
                rows[4]["monotonic_ns"] = 501_000_001u64.into();
                rows[5]["monotonic_ns"] = 502_000_000u64.into();
            }
            3 => rows[4]["event"]["residence_cap_ns"] = 1_000_000_000u64.into(),
            4 => {
                rows.pop();
            }
            _ => rows[5]["event"]["outcome"] = "incomplete".into(),
        }
        let raw = rows
            .iter()
            .map(|r| serde_json::to_string(r).unwrap() + "\n")
            .collect::<String>();
        assert!(local_contract(&settings, &serde_json::json!({"export_jsonl":raw})).is_err());
    }
    let mut forged = data.clone();
    forged["custody_verified"] = true.into();
    assert!(local_contract(&settings, &forged).is_err());
    let mut invalid = settings.clone();
    invalid["arrival_envelope"]["service_rate_bytes_per_second"] = 1_000_000.into();
    assert!(local_contract(&invalid, &data).is_err());
}
