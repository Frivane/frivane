use super::*;
use aegis_core::research_export::{ExportRow, Outcome, PoissonPhase, SCHEMA, VERSION};
use sha2::{Digest, Sha256};

fn pcap(at: u64, sizes: &[u32]) -> (String, String) {
    let mut raw = vec![0x4d, 0x3c, 0xb2, 0xa1]; // little-endian nanosecond pcap
    raw.extend_from_slice(&[2, 0, 4, 0]);
    raw.extend_from_slice(&[0; 8]);
    raw.extend_from_slice(&65535u32.to_le_bytes());
    raw.extend_from_slice(&1u32.to_le_bytes());
    for (i, &size) in sizes.iter().enumerate() {
        raw.extend_from_slice(&((at / 1_000_000_000) as u32).to_le_bytes());
        raw.extend_from_slice(&((at % 1_000_000_000) as u32 + 100 * (i as u32 + 1)).to_le_bytes());
        raw.extend_from_slice(&size.to_le_bytes());
        raw.extend_from_slice(&size.to_le_bytes());
        raw.resize(raw.len() + size as usize, 0);
    }
    (
        raw.iter().map(|b| format!("{b:02x}")).collect(),
        format!("{:x}", Sha256::digest(&raw)),
    )
}

fn stream(raw: &mut String, id: u64, events: Vec<Event>) {
    for (sequence, event) in events.into_iter().enumerate() {
        raw.push_str(
            &serde_json::to_string(&ExportRow {
                schema: SCHEMA.into(),
                version: VERSION,
                work: ResearchWork::PoissonPacketChannels,
                stream: id,
                sequence: sequence as u64,
                monotonic_ns: sequence as u64,
                event,
            })
            .unwrap(),
        );
        raw.push('\n');
    }
}
fn end() -> Event {
    Event::End {
        outcome: Outcome::Complete,
        source_eof: false,
        pending: 0,
    }
}

/// Synthetic finite-law fixture, NOT an installed run or physical capture.
pub(in super::super) fn fixture() -> Value {
    let mut local = String::new();
    let mut peer = String::new();
    let mut population = Vec::new();
    let mut captures = Vec::new();
    let mut independent_service = String::new();
    let carrier = "a".repeat(64);
    for i in 0..500u64 {
        let quantile = (i as f64 + 0.5) / 500.0;
        let gap = ((-(-quantile).ln_1p() / 100.0) * 1e9) as u64;
        let duration = gap / 10;
        for index in 0..2 {
            let arrival_ns = 10_000_000 + index * gap;
            independent_service.push_str(&format!(
                "{}\n",
                json!({"trial_id":i+500,"index":index,"bytes":8,
                "arrival_ns":arrival_ns,"started_ns":arrival_ns,"completed_ns":arrival_ns+duration})
            ));
        }
        let arrival = 10_000_000;
        let service = |index, arrival_ns| Event::TimingService {
            block: 0,
            index,
            bytes: 8,
            arrival_ns,
            nominal_ns: arrival_ns + 100,
            admitted_ns: arrival_ns,
            started_ns: arrival_ns + 100,
            completed_ns: arrival_ns + 100 + duration,
            lateness_ns: duration,
        };
        stream(
            &mut local,
            i,
            vec![
                Event::TimingSource {
                    index: 0,
                    bytes: 8,
                    arrival_ns: arrival,
                },
                service(0, arrival),
                Event::TimingSource {
                    index: 1,
                    bytes: 8,
                    arrival_ns: arrival + gap,
                },
                service(1, arrival + gap),
                end(),
            ],
        );
        stream(
            &mut peer,
            2 * i,
            vec![
                Event::TimingCollectorStarted,
                Event::TimingReceived {
                    index: 0,
                    bytes: 8,
                    arrival_ns: 1,
                },
                Event::TimingReceived {
                    index: 1,
                    bytes: 8,
                    arrival_ns: 2,
                },
                end(),
            ],
        );
        let ack = |phase| Event::Poisson {
            phase,
            index: 0,
            bytes: 1,
            records: 2,
            lateness_ns: 0,
        };
        stream(
            &mut local,
            10_000 + i,
            vec![
                Event::PoissonNativeStarted { sender: true },
                Event::PoissonProfile {
                    descriptor_sha256: [0xaa; 32],
                },
                Event::PoissonOwnerLink { owner_stream: i },
                ack(PoissonPhase::DecodeAck),
                end(),
            ],
        );
        stream(
            &mut peer,
            10_000 + i,
            vec![
                Event::PoissonNativeStarted { sender: false },
                Event::PoissonProfile {
                    descriptor_sha256: [0xaa; 32],
                },
                Event::PoissonOwnerLink {
                    owner_stream: 2 * i + 1,
                },
                ack(PoissonPhase::ControlDecoded),
                ack(PoissonPhase::DecodeAck),
                end(),
            ],
        );
        stream(
            &mut peer,
            2 * i + 1,
            vec![
                Event::PoissonLink {
                    collector_stream: 2 * i,
                },
                Event::Poisson {
                    phase: PoissonPhase::Delivered,
                    index: 0,
                    bytes: 8,
                    records: 1,
                    lateness_ns: 0,
                },
                Event::Poisson {
                    phase: PoissonPhase::Delivered,
                    index: 1,
                    bytes: 8,
                    records: 2,
                    lateness_ns: 0,
                },
                end(),
            ],
        );
        for (hypothesis, id) in [("h0", i), ("h1", i + 500)] {
            population.push(json!({"id":id,"hypothesis":hypothesis,"outcome":"complete",
                "source_stream":if hypothesis=="h1" {Some(i)} else {None},
                "collector_stream":if hypothesis=="h1" {Some(2*i)} else {None},
                "sender_control_stream":if hypothesis=="h1" {Some(10_000+i)} else {None},
                "receiver_control_stream":if hypothesis=="h1" {Some(10_000+i)} else {None},
                "delivery_stream":if hypothesis=="h1" {Some(2*i+1)} else {None}}));
            let (raw, digest) = pcap(id * 1_000_000_000, &[64]);
            captures.push(json!({"trial_id":id,"carrier_sha256":carrier,
                "retained_capture_sha256":digest,"pcap_hex":raw,"origin_unix_ns":id*1_000_000_000,
                "start_ns":0,"end_ns":1_000_000_000u64,"dropped_packets":0,
                "packets":[{"at_ns":100,"bytes":64}]}));
        }
    }
    json!({"export_jsonl":local,"experiment":{
        "peer_export_jsonl":peer,
        "independent_service_jsonl":independent_service,
        "plan":{"version":1,"native_variant":"timing","h0_trials":500,"h1_trials":500,"originals_per_h1_trial":2,
            "control_bytes_per_h1_trial":1,
            "native_profile_sha256":carrier,
            "source_rate_pps":100.0,"service_rate_pps":1000.0,
            "service_boundary":"independent_fifo_enqueue_start_complete","service_clock_resolution_ns":0,
            "alpha":0.05,"cdf_precision":0.1,"max_cdf_distance":0.2,
            "tv_precision":0.6,"max_feature_tv":0.8,"max_lateness_ns":100_000_000,
            "capture_duration_ns":1_000_000_000u64,"carrier_sha256":carrier,"packet_count_edges":[1]},
        "population":population,"captures":captures}})
}

#[test]
fn poisson_pcap_rows_and_independent_service_are_not_self_reported_write_durations() {
    let input = fixture();
    assert!(diagnose(&input).is_ok());
    for mutation in 0..6 {
        let mut altered = input.clone();
        match mutation {
            0 => altered["experiment"]["captures"][0]["packets"][0]["bytes"] = json!(63),
            1 => altered["experiment"]["captures"][0]["packets"][0]["at_ns"] = json!(101),
            2 => {
                altered["experiment"]["captures"][0]["retained_capture_sha256"] =
                    json!("f".repeat(64))
            }
            3 => altered["experiment"]["independent_service_jsonl"] = json!(""),
            4 => {
                altered["experiment"]["plan"]["service_boundary"] =
                    json!("local_native_write_started_to_completed")
            }
            5 => {
                let raw = altered["experiment"]["independent_service_jsonl"]
                    .as_str()
                    .unwrap();
                let mut rows: Vec<Value> = raw
                    .lines()
                    .map(|r| serde_json::from_str(r).unwrap())
                    .collect();
                rows[0]["started_ns"] = json!(10_000_001);
                altered["experiment"]["independent_service_jsonl"] =
                    json!(rows.iter().map(|r| format!("{r}\n")).collect::<String>());
            }
            _ => unreachable!(),
        }
        assert!(diagnose(&altered).is_err(), "forged observation {mutation}");
    }
}

#[test]
fn poisson_independent_service_excludes_waiting_and_is_not_native_write_duration() {
    let mut input = fixture();
    let raw = input["experiment"]["independent_service_jsonl"]
        .as_str()
        .unwrap();
    let mut rows: Vec<Value> = raw
        .lines()
        .map(|r| serde_json::from_str(r).unwrap())
        .collect();
    let completed = rows[0]["completed_ns"].as_u64().unwrap();
    let duration = completed - rows[0]["started_ns"].as_u64().unwrap();
    rows[1]["arrival_ns"] = rows[0]["arrival_ns"].clone();
    rows[1]["started_ns"] = json!(completed);
    rows[1]["completed_ns"] = json!(completed + duration);
    input["experiment"]["independent_service_jsonl"] =
        json!(rows.iter().map(|r| format!("{r}\n")).collect::<String>());
    let raw = input["export_jsonl"].as_str().unwrap();
    let mut local: Vec<Value> = raw
        .lines()
        .map(|r| serde_json::from_str(r).unwrap())
        .collect();
    for row in &mut local {
        if row["event"]["kind"] == "timing_service" {
            row["event"]["completed_ns"] = row["event"]["started_ns"].clone();
            row["event"]["lateness_ns"] = json!(0);
        }
    }
    input["export_jsonl"] = json!(local.iter().map(|r| format!("{r}\n")).collect::<String>());
    assert!(diagnose(&input).is_ok());
    for row in &mut rows {
        row["completed_ns"] = json!(row["started_ns"].as_u64().unwrap() + 1);
    }
    // Restoring work-conservation does not rescue the wrong service law.
    rows[1]["started_ns"] = rows[0]["completed_ns"].clone();
    rows[1]["completed_ns"] = json!(rows[1]["started_ns"].as_u64().unwrap() + 1);
    input["experiment"]["independent_service_jsonl"] =
        json!(rows.iter().map(|r| format!("{r}\n")).collect::<String>());
    assert_eq!(
        diagnose(&input).unwrap_err(),
        "poisson_observed_source_or_service_law_outside_plan"
    );
}

#[test]
fn poisson_native_peer_profile_owner_decode_and_ack_custody_refuses_forgery() {
    let input = fixture();
    for mutation in 0..7 {
        let mut altered = input.clone();
        let raw = altered["experiment"]["peer_export_jsonl"].as_str().unwrap();
        let mut rows: Vec<Value> = raw
            .lines()
            .map(|r| serde_json::from_str(r).unwrap())
            .collect();
        let control: Vec<_> = rows.iter_mut().filter(|r| r["stream"] == 10_000).collect();
        match mutation {
            0 => {
                control
                    .into_iter()
                    .find(|r| r["event"]["kind"] == "poisson_owner_link")
                    .unwrap()["event"]["owner_stream"] = json!(3)
            }
            1 => {
                control
                    .into_iter()
                    .find(|r| r["event"]["kind"] == "poisson_profile")
                    .unwrap()["event"]["descriptor_sha256"] = json!(vec![0xbb; 32])
            }
            2 => {
                control
                    .into_iter()
                    .find(|r| r["event"]["phase"] == "decode_ack")
                    .unwrap()["event"]["records"] = json!(1)
            }
            3 => {
                control
                    .into_iter()
                    .find(|r| r["event"]["phase"] == "control_decoded")
                    .unwrap()["event"]["bytes"] = json!(2)
            }
            4 => {
                control
                    .into_iter()
                    .find(|r| r["event"]["phase"] == "decode_ack")
                    .unwrap()["event"]["phase"] = json!("count_ack")
            }
            5 => {
                control
                    .into_iter()
                    .find(|r| r["event"]["kind"] == "poisson_native_started")
                    .unwrap()["event"]["sender"] = json!(true)
            }
            6 => {
                rows.retain(|r| r["stream"] != 10_000);
            }
            _ => unreachable!(),
        }
        altered["experiment"]["peer_export_jsonl"] =
            json!(rows.iter().map(|r| format!("{r}\n")).collect::<String>());
        assert!(
            diagnose(&altered).is_err(),
            "native custody mutation {mutation}"
        );
    }
}

#[test]
fn poisson_pcap_truncated_snaplen_unknown_format_and_omitted_packet_refuse() {
    let input = fixture();
    for mutation in 0..5 {
        let mut altered = input.clone();
        let hex = altered["experiment"]["captures"][0]["pcap_hex"]
            .as_str()
            .unwrap();
        let mut raw: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        match mutation {
            0 => {
                raw.pop();
            }
            1 => raw[32..36].copy_from_slice(&63u32.to_le_bytes()),
            2 => raw[0..4].copy_from_slice(&[0x0a, 0x0d, 0x0d, 0x0a]),
            3 => raw[20..24].copy_from_slice(&999u32.to_le_bytes()),
            4 => raw.truncate(24),
            _ => unreachable!(),
        }
        altered["experiment"]["captures"][0]["pcap_hex"] =
            json!(raw.iter().map(|b| format!("{b:02x}")).collect::<String>());
        altered["experiment"]["captures"][0]["retained_capture_sha256"] =
            json!(format!("{:x}", Sha256::digest(&raw)));
        assert!(diagnose(&altered).is_err(), "pcap mutation {mutation}");
    }
}

fn insertion_fixture() -> Value {
    let mut input = fixture();
    input["experiment"]["plan"]["native_variant"] = json!("insertion");
    let mut exports = [String::new(), String::new()];
    for i in 0..500u64 {
        let q = (i as f64 + 0.5) / 500.0;
        let gap = ((-(-q).ln_1p() / 100.0) * 1e9) as u64;
        let event = |phase, index, bytes, records| Event::Poisson {
            phase,
            index,
            bytes,
            records,
            lateness_ns: 0,
        };
        for (side, raw) in exports.iter_mut().enumerate() {
            let sender = side == 0;
            let mut events = vec![
                Event::PoissonNativeStarted { sender },
                Event::PoissonProfile {
                    descriptor_sha256: [0xaa; 32],
                },
            ];
            if sender {
                events.push(event(PoissonPhase::SourceArrival, 0, 8, 0));
            }
            events.push(event(PoissonPhase::OriginalDeparture, 0, 8, 1));
            if sender {
                events.push(event(PoissonPhase::SourceArrival, 1, 8, 1));
            }
            events.push(event(PoissonPhase::OriginalDeparture, 1, 8, 2));
            if sender {
                events.push(event(PoissonPhase::SourceEof, 2, 0, 2));
            }
            events.push(event(
                if sender {
                    PoissonPhase::Inserted
                } else {
                    PoissonPhase::ControlDecoded
                },
                2,
                1,
                3,
            ));
            events.push(event(PoissonPhase::Terminal, 3, 16, 4));
            events.push(event(PoissonPhase::CountAck, 0, 16, 4));
            events.push(Event::End {
                outcome: Outcome::Complete,
                source_eof: true,
                pending: 0,
            });
            let mut trial = String::new();
            stream(&mut trial, i, events);
            for line in trial.lines() {
                let mut row: Value = serde_json::from_str(line).unwrap();
                row["monotonic_ns"] =
                    json!(10_000_000 + row["sequence"].as_u64().unwrap() * gap / 2);
                raw.push_str(&format!("{row}\n"));
            }
        }
    }
    input["export_jsonl"] = json!(exports[0]);
    input["experiment"]["peer_export_jsonl"] = json!(exports[1]);
    for trial in input["experiment"]["population"].as_array_mut().unwrap() {
        trial["collector_stream"] = Value::Null;
        trial["sender_control_stream"] = Value::Null;
        trial["receiver_control_stream"] = Value::Null;
        if trial["hypothesis"] == "h1" {
            trial["delivery_stream"] = trial["source_stream"].clone();
        }
    }
    input
}

#[test]
fn poisson_insertion_native_original_control_terminal_count_ack_population() {
    let input = insertion_fixture();
    assert!(diagnose(&input).is_ok(), "{:?}", diagnose(&input));
    assert!(check(&input).is_err());
    for mutation in 0..5 {
        let mut altered = input.clone();
        let raw = altered["experiment"]["peer_export_jsonl"].as_str().unwrap();
        let mut rows: Vec<Value> = raw
            .lines()
            .map(|r| serde_json::from_str(r).unwrap())
            .collect();
        let mut control = rows.iter_mut().filter(|r| r["stream"] == 0);
        match mutation {
            0 => {
                control
                    .find(|r| r["event"]["phase"] == "count_ack")
                    .unwrap()["event"]["records"] = json!(3)
            }
            1 => {
                control.find(|r| r["event"]["phase"] == "terminal").unwrap()["event"]["bytes"] =
                    json!(15)
            }
            2 => {
                control
                    .find(|r| r["event"]["phase"] == "control_decoded")
                    .unwrap()["event"]["bytes"] = json!(2)
            }
            3 => {
                control
                    .find(|r| r["event"]["phase"] == "original_departure")
                    .unwrap()["event"]["bytes"] = json!(7)
            }
            4 => {
                control
                    .find(|r| r["event"]["phase"] == "count_ack")
                    .unwrap()["event"]["phase"] = json!("decode_ack")
            }
            _ => unreachable!(),
        }
        altered["experiment"]["peer_export_jsonl"] =
            json!(rows.iter().map(|r| format!("{r}\n")).collect::<String>());
        assert!(
            diagnose(&altered).is_err(),
            "insertion custody mutation {mutation}"
        );
    }
}

#[test]
fn poisson_quantitative_finite_law_is_not_installed_acceptance() {
    let input = fixture();
    let result = diagnose(&input).unwrap();
    assert_eq!(result.source.samples, 500);
    assert_eq!(result.service.samples, 1000);
    assert!(result.source.cdf_upper < 0.2);
    assert!(result.feature_tv_upper <= 0.8);
    assert_eq!(result.h0_trials, 500);
    assert_eq!(result.h1_trials, 500);
    assert_eq!(
        check(&input),
        Err("poisson_finite_law_checked_but_external_custody_and_preregistration_unverified")
    );
    // A fabricated attestation is an unknown field, never a way to promote PASS.
    let mut forged = input;
    forged["custody_verified"] = json!(true);
    assert!(check(&forged).is_err());
}

#[test]
fn b07_adapter_poisson_file_channel_keeps_the_experiment() {
    let inline = fixture();
    let dir = tempfile::tempdir_in(".").unwrap();
    let path = dir.path().join("poisson.jsonl");
    let bytes = inline["export_jsonl"].as_str().unwrap().as_bytes();
    std::fs::write(&path, bytes).unwrap();
    let file = json!({"export_file":{"path":path,"sha256":super::super::digest(bytes)},
        "experiment":inline["experiment"]});
    assert!(diagnose(&inline).is_ok());
    assert!(diagnose(&file).is_ok(), "merged adapter lost file channel");
    let mut mixed = file.clone();
    mixed["export_jsonl"] = inline["export_jsonl"].clone();
    assert!(diagnose(&mixed).is_err());
    let mut forged = file;
    forged["export_file"]["sha256"] = json!("0".repeat(64));
    assert!(diagnose(&forged).is_err());
}

#[test]
fn poisson_terminal_json_and_wrong_or_posthoc_plan_refuse() {
    assert!(check(&json!({"authenticated":true,"records":1000})).is_err());
    let input = fixture();
    for (key, value) in [
        ("source_rate_pps", json!(1000000.0)),
        ("service_boundary", json!("configured_mu")),
        ("alpha", json!(0)),
        ("cdf_precision", json!(0.000001)),
        ("tv_precision", json!(0.000001)),
    ] {
        let mut altered = input.clone();
        altered["experiment"]["plan"][key] = value;
        assert!(diagnose(&altered).is_err(), "plan mutation {key}");
    }
    // A self-consistent replacement plan is still not authenticated/frozen.
    assert!(check(&input).is_err());
}

#[test]
fn poisson_incomplete_population_same_carrier_and_capture_mutations_refuse() {
    let input = fixture();
    for mutation in 0..10 {
        let mut altered = input.clone();
        match mutation {
            0 => {
                altered["experiment"]["population"]
                    .as_array_mut()
                    .unwrap()
                    .remove(1);
            }
            1 => {
                altered["experiment"]["captures"]
                    .as_array_mut()
                    .unwrap()
                    .remove(1);
            }
            2 => altered["experiment"]["population"][1]["source_stream"] = json!(499),
            3 => altered["experiment"]["population"][1]["collector_stream"] = json!(2),
            4 => altered["experiment"]["captures"][1]["carrier_sha256"] = json!("b".repeat(64)),
            5 => altered["experiment"]["captures"][1]["dropped_packets"] = json!(1),
            6 => altered["experiment"]["captures"][1]["end_ns"] = json!(999),
            7 => altered["experiment"]["population"][1]["outcome"] = json!("aborted"),
            8 => {
                altered["experiment"]["captures"][1]["retained_capture_sha256"] =
                    altered["experiment"]["captures"][0]["retained_capture_sha256"].clone()
            }
            9 => {
                // Preserve syntactic sequence numbers while dropping a receiver packet.
                let raw = altered["experiment"]["peer_export_jsonl"].as_str().unwrap();
                let mut rows: Vec<Value> = raw
                    .lines()
                    .map(|l| serde_json::from_str(l).unwrap())
                    .collect();
                rows.remove(1);
                for row in rows.iter_mut().filter(|r| r["stream"] == 0) {
                    let seq = row["sequence"].as_u64().unwrap();
                    if seq > 1 {
                        row["sequence"] = json!(seq - 1);
                    }
                }
                altered["experiment"]["peer_export_jsonl"] =
                    json!(rows.iter().map(|r| format!("{r}\n")).collect::<String>());
            }
            _ => unreachable!(),
        }
        assert!(
            diagnose(&altered).is_err(),
            "population/capture mutation {mutation}"
        );
    }
}

#[test]
fn poisson_failed_unlisted_stream_cannot_be_hidden_by_successful_trials() {
    let mut input = fixture();
    let mut raw = input["export_jsonl"].as_str().unwrap().to_owned();
    stream(&mut raw, 9999, vec![Event::Aborted]);
    input["export_jsonl"] = json!(raw);
    assert_eq!(
        diagnose(&input).unwrap_err(),
        "poisson_unlisted_failed_or_foreign_stream_population"
    );
}

#[test]
fn poisson_listed_failure_is_retained_but_not_success_conditioned_into_iid_law() {
    let mut input = fixture();
    input["experiment"]["population"][1]["outcome"] = json!("incomplete");
    for key in ["export_jsonl", "peer_export_jsonl"] {
        let raw = if key == "export_jsonl" {
            &input[key]
        } else {
            &input["experiment"][key]
        };
        let mut rows: Vec<Value> = raw
            .as_str()
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        for row in &mut rows {
            let id = row["stream"].as_u64().unwrap();
            if (id == 0 || id == 10_000 || (key == "peer_export_jsonl" && id == 1))
                && row["event"]["kind"] == "end"
            {
                row["event"]["outcome"] = json!("incomplete");
            }
        }
        let raw = json!(rows
            .iter()
            .map(|row| format!("{row}\n"))
            .collect::<String>());
        if key == "export_jsonl" {
            input[key] = raw;
        } else {
            input["experiment"][key] = raw;
        }
    }
    assert_eq!(
        diagnose(&input).unwrap_err(),
        "poisson_censored_source_or_service_population_requires_registered_estimator"
    );
}

#[test]
fn poisson_pre_owner_failure_retains_native_operation_without_inventing_udp_streams() {
    let mut input = fixture();
    let trial = &mut input["experiment"]["population"][1];
    trial["source_stream"] = Value::Null;
    trial["collector_stream"] = Value::Null;
    trial["delivery_stream"] = Value::Null;
    trial["outcome"] = json!("aborted");
    for key in ["export_jsonl", "peer_export_jsonl"] {
        let raw = if key == "export_jsonl" {
            &input[key]
        } else {
            &input["experiment"][key]
        };
        let mut retained = raw
            .as_str()
            .unwrap()
            .lines()
            .map(|r| serde_json::from_str::<Value>(r).unwrap())
            .filter(|r| {
                r["stream"] != 0
                    && r["stream"] != 10_000
                    && (key == "export_jsonl" || r["stream"] != 1)
            })
            .map(|r| format!("{r}\n"))
            .collect::<String>();
        stream(
            &mut retained,
            10_000,
            vec![
                Event::PoissonNativeStarted {
                    sender: key == "export_jsonl",
                },
                Event::Aborted,
            ],
        );
        if key == "export_jsonl" {
            input[key] = json!(retained);
        } else {
            input["experiment"][key] = json!(retained);
        }
    }
    let service = input["experiment"]["independent_service_jsonl"]
        .as_str()
        .unwrap()
        .lines()
        .filter(|line| serde_json::from_str::<Value>(line).unwrap()["trial_id"] != 500)
        .map(|line| format!("{line}\n"))
        .collect::<String>();
    input["experiment"]["independent_service_jsonl"] = json!(service);
    assert_eq!(
        diagnose(&input).unwrap_err(),
        "poisson_censored_source_or_service_population_requires_registered_estimator"
    );
}

#[test]
fn poisson_same_carrier_distinct_packet_feature_populations_refuse() {
    let mut input = fixture();
    for capture in input["experiment"]["captures"].as_array_mut().unwrap() {
        if capture["trial_id"].as_u64().unwrap() >= 500 {
            capture["packets"]
                .as_array_mut()
                .unwrap()
                .push(json!({"at_ns":200,"bytes":64}));
            let id = capture["trial_id"].as_u64().unwrap();
            let (raw, digest) = pcap(id * 1_000_000_000, &[64, 64]);
            capture["pcap_hex"] = json!(raw);
            capture["retained_capture_sha256"] = json!(digest);
        }
    }
    assert_eq!(
        diagnose(&input).unwrap_err(),
        "poisson_same_carrier_feature_tv_outside_plan"
    );
}
