use super::*;
use serde_json::json;
use sha2::{Digest, Sha256};

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn fixture(root: &Path) -> Value {
    let mut attempts = Vec::new();
    for label in 0..2u8 {
        // Synthetic, raw-IP, complete UDP frames; not installed evidence.
        let mut data = vec![
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 101, 0, 0,
            0,
        ];
        for (us, reverse) in [(0, false), (500_000, true), (999_999, false)] {
            let mut packet = vec![0u8; 28 + usize::from(label)];
            packet[0] = 0x45;
            let n = packet.len() as u16;
            packet[2..4].copy_from_slice(&n.to_be_bytes());
            packet[9] = 17;
            let (a, b, ap, bp) = if reverse {
                (2, 1, 8443u16, 12000u16)
            } else {
                (1, 2, 12000, 8443)
            };
            packet[12..16].copy_from_slice(&[192, 0, 2, a]);
            packet[16..20].copy_from_slice(&[192, 0, 2, b]);
            packet[20..22].copy_from_slice(&ap.to_be_bytes());
            packet[22..24].copy_from_slice(&bp.to_be_bytes());
            packet[24..26].copy_from_slice(&(n - 20).to_be_bytes());
            for v in [1u32, us, n.into(), n.into()] {
                data.extend_from_slice(&v.to_le_bytes());
            }
            data.extend_from_slice(&packet);
        }
        let path = root.join(format!("capture{label}.pcap"));
        aegis_core::secret_file::write_private_new(&path, &data).unwrap();
        let event = |id, ns| json!({"id":id,"ns":ns,"bytes":100});
        attempts.push(json!({
            "pair_id":"pair1", "label":label, "carrier_sha256":"a".repeat(64),
            "outcome":if label == 0 {"completed"} else {"refused"},
            "started_unix_us":1_000_000,"terminal_drained_unix_us":1_999_999,
            "local_horizon_ns":1_000_000_000,
            "source": [event(0,0),event(1,100_000_000)],
            "admission": [event(0,0),event(1,100_000_000)],
            "send_completion": [event(0,200_000_000),event(1,500_000_000)],
            "receiver": [event(1,0)],
            "capture": {"path":path,"sha256":digest(&data),"independent_observer_declared":true,
                "started_unix_us":1_000_000,"finished_exclusive_unix_us":2_000_000,
                "flow":{"protocol":"udp","client":{"ip":"192.0.2.1","port":12000},
                    "peer":{"ip":"192.0.2.2","port":8443}}}
        }));
    }
    json!({"schema_version":1,"source_kind":"synthetic_fixture","carrier_sha256":"a".repeat(64),
        "planned_pairs":["pair1"],"count_window_ns":250_000_000,
        "service_rate_bytes_per_second":1000,"service_latency_ns":0,"attempts":attempts})
}
fn check(v: &Value) -> Result<Value, &'static str> {
    analyze(&serde_json::to_vec(v).unwrap())
}

#[test]
fn complete_pair_keeps_failures_distinct_boundaries_and_full_wire() {
    let root = tempfile::tempdir().unwrap();
    let v = fixture(root.path());
    let r = check(&v).unwrap();
    assert_eq!(r["attempts"].as_array().unwrap().len(), 2);
    assert_eq!(r["refusal_rate"], 0.5);
    assert_eq!(r["source_kind"], "synthetic_fixture");
    assert_eq!(r["operational_claim_verified"], false);
    let a = &r["attempts"][0];
    assert_eq!(a["peak_pending_bytes"], 200);
    assert_eq!(a["max_local_residence_ns"], 400_000_000);
    assert_eq!(a["receiver_missing_records"], 1);
    assert_eq!(a["whole_wire"]["selected_packet_rows"], 3);
    assert_eq!(a["whole_wire"]["selected_wire_frame_bytes"], 84);
    assert_eq!(a["source_law"]["count"], 2);
}
#[test]
fn receipt_rejects_missing_capture_success_only_and_source_or_service_evidence() {
    let root = tempfile::tempdir().unwrap();
    let v = fixture(root.path());
    assert!(check(&v).is_ok());
    for key in [
        "capture",
        "source",
        "admission",
        "send_completion",
        "receiver",
    ] {
        let mut x = v.clone();
        x["attempts"][1].as_object_mut().unwrap().remove(key);
        assert!(check(&x).is_err(), "{key}");
    }
    let mut x = v.clone();
    x["attempts"].as_array_mut().unwrap().pop();
    assert!(check(&x).is_err());
    let mut x = v.clone();
    x["planned_pairs"] = json!(["pair1", "omitted"]);
    assert!(check(&x).is_err());
}
#[test]
fn receipt_rejects_carrier_crop_relabelled_capture_and_boundary_forgery() {
    let root = tempfile::tempdir().unwrap();
    let v = fixture(root.path());
    assert!(check(&v).is_ok());
    for (key, value) in [
        ("carrier_sha256", json!("b".repeat(64))),
        ("terminal_drained_unix_us", json!(2_000_000)),
    ] {
        let mut x = v.clone();
        x["attempts"][1][key] = value;
        assert!(check(&x).is_err());
    }
    let mut x = v.clone();
    x["attempts"][1]["capture"]["sha256"] = json!("0".repeat(64));
    assert!(check(&x).is_err());
    let mut x = v.clone();
    x["attempts"][1]["send_completion"][0]["ns"] = json!(1_100_000_000u64);
    assert!(check(&x).is_err());
    let mut x = v.clone();
    x["attempts"][1]["send_completion"][0]["bytes"] = json!(101);
    assert!(check(&x).is_err());
}

#[test]
fn fifo_diagnostic_cannot_skip_an_older_pending_record() {
    let root = tempfile::tempdir().unwrap();
    let mut v = fixture(root.path());
    v["attempts"][0]["send_completion"] = json!([{"id":1,"ns":500_000_000,"bytes":100}]);
    let r = check(&v).unwrap();
    let a = &r["attempts"][0];
    assert_eq!(a["fifo_among_completed_records"], false);
    assert_eq!(a["pending_bytes_at_end"], 100);
    assert_eq!(a["max_pending_age_at_end_ns"], 1_000_000_000u64);
}

#[test]
fn receiver_clock_loss_duplicates_reordering_and_zero_windows_are_separate() {
    let root = tempfile::tempdir().unwrap();
    let mut v = fixture(root.path());
    v["attempts"][0]["receiver"] = json!([
        {"id":1,"ns":0,"bytes":100},
        {"id":1,"ns":1,"bytes":100},
        {"id":0,"ns":2,"bytes":100}
    ]);
    let r = check(&v).unwrap();
    let a = &r["attempts"][0];
    assert_eq!(a["receiver_missing_records"], 0);
    assert_eq!(a["receiver_duplicate_records"], 1);
    assert_eq!(a["receiver_reordered_records"], 1);
    assert_eq!(a["source_law"]["window_count_moments"]["samples"], 4);
    assert_eq!(a["source_law"]["window_count_fano"], 1.5);
    assert_eq!(a["max_observed_busy_period_service_deficit_bytes"], 200);
    assert_eq!(a["local_service_residual_ns"]["mean"], 250_000_000.0);
    assert_eq!(r["poisson_law_verified"], false);
    assert_eq!(r["internet_service_curve_verified"], false);
}

#[test]
fn receipt_rejects_ambiguous_inventory_clocks_and_unmatched_records() {
    let root = tempfile::tempdir().unwrap();
    let v = fixture(root.path());
    for (key, value) in [
        ("pair_id", json!("unplanned")),
        ("label", json!(0)),
        ("local_horizon_ns", json!(500_000_000)),
        ("source", json!([{"id":0,"ns":0,"bytes":100}])),
        ("admission", json!([{"id":0,"ns":300_000_000,"bytes":100}])),
        (
            "send_completion",
            json!([
                {"id":0,"ns":200_000_000,"bytes":100},
                {"id":0,"ns":500_000_000,"bytes":100}
            ]),
        ),
        ("receiver", json!([{"id":9,"ns":0,"bytes":100}])),
    ] {
        let mut x = v.clone();
        x["attempts"][1][key] = value;
        assert!(check(&x).is_err(), "{key}");
    }
    let mut x = v.clone();
    x["count_window_ns"] = json!(0);
    assert!(check(&x).is_err());
    x = v.clone();
    x["attempts"][1]["capture"]["path"] = v["attempts"][0]["capture"]["path"].clone();
    assert!(check(&x).is_err());
    x = v.clone();
    x["attempts"][1]["capture"]["independent_observer_declared"] = json!(false);
    assert!(check(&x).is_err());
}

#[test]
fn private_offline_cli_writes_aggregate_once_without_record_or_endpoint_export() {
    let root = tempfile::tempdir().unwrap();
    let v = fixture(root.path());
    let input = root.path().join("study.json");
    let output = root.path().join("report.json");
    let bytes = serde_json::to_vec(&v).unwrap();
    aegis_core::secret_file::write_private_new(&input, &bytes).unwrap();
    run(&input, &output).unwrap();
    let report = aegis_core::secret_file::read(&output, MAX_MANIFEST).unwrap();
    let r: Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(r["input_sha256"], digest(&bytes));
    let text = std::str::from_utf8(&report).unwrap();
    assert!(!text.contains("192.0.2."));
    assert!(!text.contains("capture0.pcap"));
    assert!(run(&input, &output).is_err());
    assert_eq!(std::fs::read(output).unwrap(), *report);
}
