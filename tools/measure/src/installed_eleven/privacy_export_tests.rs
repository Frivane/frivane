//! Positive diagnostics come only from actual production agreement/workers.
//! These in-memory source runs do not attest a DEB, physical packets or labels.
use super::*;
use aegis_core::traffic_privacy::research_export::{ExportConfig, ExportWork, Exporter};
use aegis_core::{
    carrier_runtime::{PrivacySettings, ShapingCleanupOwner},
    secure_channel::relay_shaping,
};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{Duration, Instant},
};

pub(super) fn profile(work: Work, conditional: bool) -> PrivacySettings {
    let settings = match work {
        Work::PrivacyAgainstStatisticalInference => json!({
            "joint_counts":[[1]],"length_bin_upper":[1],"actions":[{"padded_bytes":1,"delay_ms":0}],
            "delay_cost_per_ms":0,"cost_budget":0,"optimizer_iterations":64,"optimizer_gap_millibits":1,
            "optimizer_timeout_ms":3000,"buffer_bytes":16,"max_wire_bytes":1_048_576,
            "io_timeout_ms":3000,"session_timeout_ms":60000,"max_queue_delay_ms":100000
        }),
        Work::RateDistortionForEncryptedTraffic => json!({
            "class_weights":[1],"client_to_server_counts":[[1,1]],"server_to_client_counts":[[1,1]],
            "target_classes":[],"unmatched_traffic_class":0,"policy_ack_class":0,"distortion_microunits":0,
            "optimizer_iterations":64,"optimizer_gap_millibits":1,"optimizer_timeout_ms":3000,
            "buffer_bytes":128,"wire_batch_bytes":128,"max_wire_bytes":1_048_576,
            "io_timeout_ms":3000,"session_timeout_ms":60000,"max_queue_delay_ms":400000
        }),
        Work::MinimumEntropyCoupling => {
            let mut settings = json!({"tokens":[[97],[98]],"weights":[1,1],"capacity":2,"horizon":256,
                "max_records":32,"buffer_bytes":16,"max_wire_bytes":8192,"io_timeout_ms":3000,"session_timeout_ms":60000});
            if conditional {
                settings["conditional_model"] = json!({"initial_state":0,"state_weights":[[1,1],[1,1]],"next_states":[[0,1],[1,0]]});
            }
            settings
        }
        _ => unreachable!(),
    };
    let mut p = json!({"payload_bytes":1024,"cadence_ms":1,"buffer_bytes":65536,"max_wire_bytes":1_048_576,
        "io_timeout_ms":3000,"session_timeout_ms":60000,"max_queue_delay_ms":400000});
    p[work.setting()] = settings;
    let p: PrivacySettings = serde_json::from_value(p).unwrap();
    p.validate().unwrap();
    p
}

async fn real_output(work: Work, conditional: bool) -> (Value, Value) {
    let p = profile(work, conditional);
    let settings = serde_json::to_value(&p).unwrap()[work.setting()].clone();
    let w = match work {
        Work::PrivacyAgainstStatisticalInference => ExportWork::PrivacyAgainstStatisticalInference,
        Work::RateDistortionForEncryptedTraffic => ExportWork::RateDistortionForEncryptedTraffic,
        Work::MinimumEntropyCoupling => ExportWork::MinimumEntropyCoupling,
        _ => unreachable!(),
    };
    let dir = tempfile::tempdir_in(".").unwrap();
    let path = dir.path().join("native.jsonl");
    let exporter = Exporter::open(&ExportConfig {
        path: path.clone(),
        works: vec![w],
        max_bytes: 16_777_216,
    })
    .unwrap();
    let owner = ShapingCleanupOwner::with_privacy_export(exporter.session(w).unwrap());
    let origin = Instant::now();
    let deadline = origin + Duration::from_secs(60);
    let admission = if let Some(s) = &p.liu_channel {
        let context = s
            .traffic_context(
                "fixture.invalid",
                443,
                aegis_core::secure_channel::Transport::Tcp,
            )
            .unwrap();
        Some(
            relay_shaping::prepare_liu_admission(&p, context, origin, deadline)
                .await
                .unwrap(),
        )
    } else {
        None
    };
    let (client_wire, server_wire) = tokio::io::duplex(65536);
    let (client, server) = tokio::join!(
        relay_shaping::client_admitted(client_wire, Some(&p), deadline, admission),
        relay_shaping::server_bound_with_training_owned(
            server_wire,
            Some(&p),
            origin,
            deadline,
            None,
            Some(&owner)
        )
    );
    let mut client = client.unwrap();
    let (mut server, _) = server.unwrap();
    let exchanges = if work == Work::MinimumEntropyCoupling {
        2
    } else {
        256
    };
    for i in 0..exchanges {
        let bytes: &[u8] = if work == Work::RateDistortionForEncryptedTraffic && i % 2 == 0 {
            b"ab"
        } else {
            b"a"
        };
        client.write_all(bytes).await.unwrap();
        let mut got = vec![0; bytes.len()];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(got, bytes);
        server.write_all(&got).await.unwrap();
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(got, bytes);
    }
    client.shutdown().await.unwrap();
    assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);
    server.shutdown().await.unwrap();
    assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
    for _ in 0..8 {
        tokio::task::yield_now().await;
        assert_eq!(server.read(&mut []).await.unwrap(), 0);
        if owner.observation().joined == 1 {
            break;
        }
    }
    assert_eq!(owner.observation().joined, 1);
    let text = std::fs::read_to_string(path).unwrap();
    assert!(!text.contains("fixture.invalid"));
    (settings, json!({"process_export_jsonl":text}))
}

fn diagnostic(work: Work, settings: &Value, data: &Value) -> Result<(), &'static str> {
    match work {
        Work::PrivacyAgainstStatisticalInference => {
            privacy_against_statistical_inference::diagnostic(settings, data).map(|_| ())
        }
        Work::RateDistortionForEncryptedTraffic => {
            rate_distortion_for_encrypted_traffic::diagnostic(settings, data).map(|_| ())
        }
        Work::MinimumEntropyCoupling => {
            minimum_entropy_coupling::diagnostic(settings, data).map(|_| ())
        }
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn b07_multiple_native_sessions_check_separately_and_reject_failed_population() {
    for work in [
        Work::PrivacyAgainstStatisticalInference,
        Work::RateDistortionForEncryptedTraffic,
        Work::MinimumEntropyCoupling,
    ] {
        let (settings, data) = real_output(work, false).await;
        let original: Vec<Value> = data["process_export_jsonl"]
            .as_str()
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let mut rows = original.clone();
        let clock_offset = original.last().unwrap()["monotonic_ns"].as_u64().unwrap() + 1;
        for mut row in original {
            row["session"] = json!(1);
            row["sequence"] = json!(rows.len());
            row["monotonic_ns"] = json!(row["monotonic_ns"].as_u64().unwrap() + clock_offset);
            rows.push(row);
        }
        let wrap = |rows: &[Value]| {
            json!({"process_export_jsonl":rows.iter()
            .map(|row| serde_json::to_string(row).unwrap() + "\n").collect::<String>()})
        };
        assert_eq!(
            diagnostic(work, &settings, &wrap(&rows)),
            Ok(()),
            "{work:?}"
        );
        rows.last_mut().unwrap()["observation"]["outcome"] = json!("refused");
        assert!(diagnostic(work, &settings, &wrap(&rows)).is_err());
        rows.pop();
        assert!(diagnostic(work, &settings, &wrap(&rows)).is_err());
    }
}

#[tokio::test]
async fn actual_exporter_fixtures_check_bounded_laws_but_never_invent_installed_pass() {
    for (work, conditional) in [
        (Work::PrivacyAgainstStatisticalInference, false),
        (Work::RateDistortionForEncryptedTraffic, false),
        (Work::MinimumEntropyCoupling, false),
        (Work::MinimumEntropyCoupling, true),
    ] {
        let (settings, data) = real_output(work, conditional).await;
        assert_eq!(
            diagnostic(work, &settings, &data),
            Ok(()),
            "{work:?}, conditional={conditional}"
        );
        assert!(
            check_law(work, &settings, &data).is_err(),
            "bounded source output cannot supply missing custody/calibration"
        );
        let original: Vec<Value> = data["process_export_jsonl"]
            .as_str()
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        for mutation in 0..10 {
            let mut rows = original.clone();
            match mutation {
                0 => rows[0]["schema"] = json!("foreign.schema"),
                1 => {
                    rows.remove(2);
                }
                2 => rows[0]["work"] = json!("poisson_packet_channels"),
                3 => rows[0]["domain"] = json!("physical_packet"),
                4 => {
                    rows.pop();
                }
                5 => rows[0]["payload"] = json!("forbidden extra field"),
                6 => {
                    let event = if work == Work::MinimumEntropyCoupling {
                        "codec_step"
                    } else {
                        "sampler"
                    };
                    let row = rows
                        .iter_mut()
                        .find(|r| r["observation"]["event"] == event)
                        .unwrap();
                    if event == "sampler" {
                        row["observation"]["law"]["counts"][0] = json!(0);
                    } else {
                        row["observation"]["block"] = json!(999);
                    }
                }
                7 => {
                    let event = if work == Work::MinimumEntropyCoupling {
                        "token"
                    } else {
                        "draw"
                    };
                    let row = rows
                        .iter_mut()
                        .find(|r| r["observation"]["event"] == event)
                        .unwrap();
                    if event == "token" {
                        row["observation"]["state"] = json!(999);
                    } else {
                        row["observation"]["class"] = json!(99);
                    }
                }
                8 => {
                    let event = if work == Work::MinimumEntropyCoupling {
                        "decode"
                    } else {
                        "record"
                    };
                    let position = rows
                        .iter()
                        .position(|r| r["observation"]["event"] == event)
                        .unwrap();
                    rows.remove(position);
                    for (sequence, row) in rows.iter_mut().enumerate() {
                        row["sequence"] = json!(sequence);
                    }
                }
                9 => {
                    let event = if work == Work::MinimumEntropyCoupling {
                        "cover_profile"
                    } else {
                        "sampler"
                    };
                    let row = rows
                        .iter_mut()
                        .find(|r| r["observation"]["event"] == event)
                        .unwrap();
                    row["observation"]["profile"] = json!("00".repeat(32));
                }
                _ => unreachable!(),
            }
            let text: String = rows
                .iter()
                .map(|r| format!("{}\n", serde_json::to_string(r).unwrap()))
                .collect();
            let changed = json!({"process_export_jsonl":text});
            assert!(
                diagnostic(work, &settings, &changed).is_err(),
                "{work:?}: mutation {mutation}"
            );
        }
    }
}
