use super::*;
use aegis_core::research_export::{ExportConfig, Exporter, ResearchWork};
use aegis_core::traffic_privacy::{bittraps::*, netshaper::*};
use rand::{rngs::StdRng, SeedableRng};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;
use zeroize::Zeroizing;

#[test]
fn b07_file_backed_raw_export_preserves_population_beyond_journal_cap() {
    use aegis_core::research_export::{Event, ExportRow, SCHEMA, VERSION};
    let dir = tempfile::tempdir_in(".").unwrap();
    let path = dir.path().join("large-raw.jsonl");
    let mut file = File::create(&path).unwrap();
    let padding = " ".repeat(1024 * 1024);
    let mut hasher = Sha256::new();
    for sequence in 0..17 {
        let row = ExportRow {
            schema: SCHEMA.into(),
            version: VERSION,
            work: ResearchWork::BitTraps,
            stream: 0,
            sequence,
            monotonic_ns: sequence,
            event: Event::Begin {
                slots: 1,
                epochs: 1,
                queue_cap: 1,
                release_cap: 1,
            },
        };
        let line = padding.clone() + &serde_json::to_string(&row).unwrap() + "\n";
        file.write_all(line.as_bytes()).unwrap();
        hasher.update(line.as_bytes());
    }
    drop(file);
    let data = serde_json::json!({"export_file":{"path":path,"sha256":format!("{:x}", hasher.finalize())}});
    let streams = raw_export::streams(&data, ResearchWork::BitTraps).unwrap();
    assert_eq!(streams[&0].len(), 17);
    let mut forged = data.clone();
    forged["export_file"]["sha256"] = serde_json::json!("0".repeat(64));
    assert!(raw_export::streams(&forged, ResearchWork::BitTraps).is_err());
}

pub(super) async fn fixture(work: ResearchWork) -> (Value, Value) {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = dir.path().join("export.jsonl");
    let export = Exporter::open(&ExportConfig {
        path: path.clone(),
        works: vec![work],
        max_bytes: 1_048_576,
    })
    .unwrap();
    let mut rng = StdRng::seed_from_u64(81);
    let end = Instant::now() + Duration::from_secs(10);
    let settings = if work == ResearchWork::BitTraps {
        let p = BitTrapsConfig::new(
            128,
            Duration::from_millis(10),
            Duration::from_millis(5),
            64,
            vec![(8, 1), (16, 1)],
        )
        .unwrap();
        let settings = serde_json::to_value(BitTrapsSettings::from(p.clone())).unwrap();
        BitTrapsSession::new(
            p,
            BitTrapsMaterial::from_preprovisioned(Zeroizing::new([7; 32])),
        )
        .unwrap()
        .with_research_export(Some(export))
        .send_with_rng(&b"actual source"[..], tokio::io::sink(), end, &mut rng)
        .await
        .unwrap();
        settings
    } else {
        let p = NetShaperProfile::new(
            128,
            Duration::from_millis(10),
            Duration::from_secs(2),
            Duration::from_millis(5),
            64,
            64,
            8,
            1_000_000,
            1,
        )
        .unwrap();
        let settings = serde_json::to_value(NetShaperConfig::from(p.clone())).unwrap();
        NetShaperSession::new(
            p,
            NetShaperMaterial::from_preprovisioned(Zeroizing::new([7; 32]), [3; 8]),
        )
        .with_research_export(Some(export))
        .send_with_rng(&b"actual source"[..], tokio::io::sink(), end, &mut rng)
        .await
        .unwrap();
        settings
    };
    (
        settings,
        serde_json::json!({"export_jsonl": std::fs::read_to_string(path).unwrap()}),
    )
}

#[tokio::test(start_paused = true)]
async fn b07_adapter_file_channel_is_not_lost_at_merged_typed_inputs() {
    for work in [ResearchWork::BitTraps, ResearchWork::NetShaper] {
        let (settings, inline) = fixture(work).await;
        let dir = tempfile::tempdir_in(".").unwrap();
        let path = dir.path().join("complete-producer.jsonl");
        let bytes = inline["export_jsonl"].as_str().unwrap().as_bytes();
        fs::write(&path, bytes).unwrap();
        let file = serde_json::json!({"export_file":{"path":path,"sha256":digest(bytes)}});
        let check = |data: &Value| match work {
            ResearchWork::BitTraps => bit_traps::check(&settings, data),
            _ => net_shaper::check(&settings, data),
        };
        assert_eq!(check(&inline), Ok(()));
        assert_eq!(
            check(&file),
            Ok(()),
            "{work:?}: merged adapter lost file channel"
        );
        let mut mixed = file.clone();
        mixed["export_jsonl"] = inline["export_jsonl"].clone();
        assert!(check(&mixed).is_err());
        let mut forged = file;
        forged["export_file"]["sha256"] = "0".repeat(64).into();
        assert!(check(&forged).is_err());
    }
}

fn rewrite(data: &Value, mut edit: impl FnMut(&mut Vec<Value>)) -> Value {
    let mut rows: Vec<Value> = data["export_jsonl"]
        .as_str()
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    edit(&mut rows);
    serde_json::json!({"export_jsonl": rows.iter().map(|r| serde_json::to_string(r).unwrap() + "\n").collect::<String>()})
}

#[tokio::test(start_paused = true)]
async fn failed_lifecycle_retains_unflushed_draws_and_sampler_refusals() {
    for work in [ResearchWork::BitTraps, ResearchWork::NetShaper] {
        let (settings, data) = fixture(work).await;
        let failed = rewrite(&data, |rows| {
            let sample = rows
                .iter()
                .rposition(|r| r["event"]["kind"] == "sample")
                .unwrap();
            rows.truncate(sample + 1);
            let mut failure = rows.last().unwrap().clone();
            failure["sequence"] = (sample + 1).into();
            failure["event"] = serde_json::json!({"kind":"failure","reason":"timeout"});
            rows.push(failure.clone());
            failure["sequence"] = (sample + 2).into();
            failure["event"] = serde_json::json!({"kind":"lifecycle_end","outcome":"incomplete"});
            rows.push(failure);
        });
        let refused = rewrite(&failed, |rows| {
            let sample = rows
                .iter_mut()
                .rfind(|r| r["event"]["kind"] == "sample")
                .unwrap();
            sample["event"]["noise"] = Value::Null;
            sample["event"]["service"] = Value::Null;
            sample["event"]["outcome"] = "incomplete".into();
        });
        for (data, expected_draws, expected_refusals) in [(&failed, 128, 0), (&refused, 127, 1)] {
            let proof = if work == ResearchWork::BitTraps {
                serde_json::to_value(bit_traps::evidence(&settings, data).unwrap()).unwrap()
            } else {
                serde_json::to_value(net_shaper::evidence(&settings, data).unwrap()).unwrap()
            };
            assert_eq!(proof["slots"], 127);
            assert_eq!(proof["draws"], expected_draws);
            assert_eq!(proof["sampler_refusals"], expected_refusals);
            assert!(proof["missing_lifecycle"].is_string());
        }
        let forged = rewrite(&failed, |rows| {
            rows.last_mut().unwrap()["event"]["outcome"] = "complete".into();
        });
        assert!(if work == ResearchWork::BitTraps {
            bit_traps::evidence(&settings, &forged).is_err()
        } else {
            net_shaper::evidence(&settings, &forged).is_err()
        });
    }
}

#[tokio::test(start_paused = true)]
async fn native_peer_lifecycle_exports_feed_typed_adapters_without_inventing_a_law() {
    use aegis_core::carrier_runtime::{PrivacySettings, ShapingCleanupOwner};
    use aegis_core::secure_channel::relay_shaping;
    for work in [ResearchWork::BitTraps, ResearchWork::NetShaper] {
        let (mut settings, _) = fixture(work).await;
        let selector = if work == ResearchWork::BitTraps {
            "bit_traps"
        } else {
            settings["privacy_budget"] = serde_json::json!({
                "name":"measure-native-lifecycle", "rho_limit_n":"1000000", "rho_limit_d":"1"
            });
            "net_shaper"
        };
        let mut privacy = serde_json::json!({
            "payload_bytes":64, "cadence_ms":10, "buffer_bytes":64,
            "max_wire_bytes":1048576, "io_timeout_ms":5,
            "session_timeout_ms":5000, "max_queue_delay_ms":5000
        });
        privacy[selector] = settings.clone();
        let profile: PrivacySettings = serde_json::from_value(privacy).unwrap();
        let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let path = dir.path().join("native.jsonl");
        let export = Exporter::open(&ExportConfig {
            path: path.clone(),
            works: vec![work],
            max_bytes: 1_048_576,
        })
        .unwrap();
        let owner = ShapingCleanupOwner::with_shaping_export(export.clone());
        let peer = ShapingCleanupOwner::with_shaping_export(export);
        let (a, b) = tokio::io::duplex(4096);
        let end = Instant::now() + Duration::from_secs(5);
        let (a, b) = tokio::join!(
            relay_shaping::client_owned(a, Some(&profile), end, Some(&owner)),
            relay_shaping::server_with_training_owned(b, Some(&profile), end, None, Some(&peer))
        );
        drop(a.unwrap());
        drop(b.unwrap());
        owner.cancel_and_join_until(end).await.unwrap();
        peer.cancel_and_join_until(end).await.unwrap();
        let data = serde_json::json!({"export_jsonl":std::fs::read_to_string(path).unwrap()});
        let proof = if work == ResearchWork::BitTraps {
            serde_json::to_value(bit_traps::evidence(&settings, &data).unwrap()).unwrap()
        } else {
            serde_json::to_value(net_shaper::evidence(&settings, &data).unwrap()).unwrap()
        };
        assert_eq!(proof["lifecycle"]["trials"], 2);
        assert_eq!(proof["lifecycle"]["sessions"], 2);
        assert_eq!(proof["lifecycle"]["directions"], 4);
        let peers = proof["lifecycle"]["peer_sessions"].as_array().unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0]["tag"], peers[1]["tag"]);
        assert_eq!(proof["missing_law"], "insufficient_draw_population");
        assert!(proof["missing_lifecycle"].is_null());
        assert!(proof.get("pass").is_none());
        let missing_direction = rewrite(&data, |rows| {
            let stream = rows
                .iter()
                .find(|r| r["event"]["kind"] == "direction")
                .unwrap()["stream"]
                .clone();
            rows.retain(|r| r["stream"] != stream);
        });
        assert!(if work == ResearchWork::BitTraps {
            bit_traps::evidence(&settings, &missing_direction).is_err()
        } else {
            net_shaper::evidence(&settings, &missing_direction).is_err()
        });
        super::gate_tests::assert_native_lifecycle_reaches_refusing_core(
            if work == ResearchWork::BitTraps {
                Work::BitTraps
            } else {
                Work::NetShaper
            },
            settings,
            data,
            missing_direction,
        );
    }
}

#[tokio::test(start_paused = true)]
async fn network_calculus_fixture_is_actual_duplex_accept_encoder_flush_trace() {
    use aegis_core::carrier_runtime::{
        shape_authenticated_owned, PrivacySettings, ShapingCleanupOwner,
    };
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = dir.path().join("nc.jsonl");
    let export = Exporter::open(&ExportConfig {
        path: path.clone(),
        works: vec![ResearchWork::NetworkCalculus],
        max_bytes: 1_048_576,
    })
    .unwrap();
    let owner = ShapingCleanupOwner::with_shaping_export(export);
    let settings = serde_json::json!({"payload_bytes": 8, "cadence_ms": 10, "buffer_bytes": 64, "max_wire_bytes": 1048576, "io_timeout_ms": 5, "session_timeout_ms": 5000, "max_queue_delay_ms": 500, "arrival_envelope": {"burst_bytes": 8, "arrival_rate_bytes_per_second": 64, "service_rate_bytes_per_second": 128, "service_latency_ns": 20000000}});
    let profile: PrivacySettings = serde_json::from_value(settings.clone()).unwrap();
    let (a, b) = tokio::io::duplex(4096);
    let mut client = shape_authenticated_owned(a, Some(&profile), Some(&owner)).unwrap();
    let mut peer = shape_authenticated_owned(b, Some(&profile), None).unwrap();
    let receiving = tokio::spawn(async move {
        peer.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).await.unwrap();
        bytes
    });
    for _ in 0..64 {
        client.write_all(&[42]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    client.shutdown().await.unwrap();
    client.read_to_end(&mut Vec::new()).await.unwrap();
    assert_eq!(receiving.await.unwrap(), vec![42; 64]);
    let data = serde_json::json!({"export_jsonl": std::fs::read_to_string(path).unwrap()});
    check_law(Work::NetworkCalculus, &settings, &data).unwrap();
    for mutation in 0..4 {
        let corrupt = rewrite(&data, |rows| match mutation {
            0 => rows[0]["event"]["offset"] = 1.into(),
            1 => rows[1]["event"]["bytes"] = 9999.into(),
            2 => rows[2]["event"]["residence_cap_ns"] = 1.into(),
            _ => {
                rows.pop();
            }
        });
        assert!(check_law(Work::NetworkCalculus, &settings, &corrupt).is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn producer_generated_raw_fixtures_check_only_bounded_inner_laws() {
    for (work, law) in [
        (ResearchWork::BitTraps, Work::BitTraps),
        (ResearchWork::NetShaper, Work::NetShaper),
    ] {
        let (settings, data) = fixture(work).await;
        check_law(law, &settings, &data).unwrap();
        for mutation in 0..8 {
            let corrupt = rewrite(&data, |rows| match mutation {
                0 => rows[0]["schema"] = "foreign".into(),
                1 => rows[0]["version"] = 2.into(),
                2 => {
                    rows.remove(1);
                }
                3 => rows[0]["work"] = "network_calculus".into(),
                4 => rows[1]["physical_packets"] = 1.into(),
                5 => rows.pop().map(|_| ()).unwrap(),
                6 => rows[1]["event"]["query"] = 99999.into(),
                _ => rows[1]["event"]["charged_n"] = "99999".into(),
            });
            assert!(
                check_law(law, &settings, &corrupt).is_err(),
                "mutation {mutation}"
            );
        }
        let foreign = if law == Work::BitTraps {
            Work::NetShaper
        } else {
            Work::BitTraps
        };
        assert!(check_law(foreign, &settings, &data).is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn completed_schedule_rejects_unconsumed_draw_or_charge() {
    for (work, law, kind) in [
        (ResearchWork::BitTraps, Work::BitTraps, "sample"),
        (ResearchWork::NetShaper, Work::NetShaper, "charge"),
    ] {
        let (settings, data) = fixture(work).await;
        let corrupt = rewrite(&data, |rows| {
            let mut extra = rows
                .iter()
                .find(|r| r["event"]["kind"] == kind)
                .unwrap()
                .clone();
            let terminal = rows.len() - 1;
            extra["sequence"] = (terminal as u64).into();
            extra["monotonic_ns"] = rows[terminal]["monotonic_ns"].clone();
            extra["event"]["epoch"] = 1.into();
            extra["event"]["slot"] = 0.into();
            if kind == "charge" {
                extra["event"]["charged_n"] = (129u128 * 64 * 64).to_string().into();
            }
            rows[terminal]["sequence"] = (terminal as u64 + 1).into();
            rows.insert(terminal, extra);
        });
        assert!(check_law(law, &settings, &corrupt).is_err(), "{law:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn raw_law_evidence_never_promotes_missing_population_or_self_attestation() {
    let (settings, data) = fixture(ResearchWork::BitTraps).await;
    let proof = bit_traps::evidence(&settings, &data).unwrap();
    assert_eq!(proof.missing_law, Some("conditional_service_plan_missing"));
    assert!(serde_json::to_value(proof).unwrap().get("pass").is_none());
    let mut invalid = settings;
    invalid["slots"] = 0.into();
    assert!(bit_traps::evidence(&invalid, &data).is_err());

    let (settings, data) = fixture(ResearchWork::NetShaper).await;
    let proof = net_shaper::evidence(&settings, &data).unwrap();
    assert_eq!(proof.missing_law, Some("full_support_tail_plan_missing"));
    assert!(proof.missing_lifecycle.is_some());
    assert!(serde_json::to_value(proof).unwrap().get("pass").is_none());
    let mut forged = data.clone();
    forged["custody_verified"] = true.into();
    assert!(net_shaper::evidence(&settings, &forged).is_err());
    let mut invalid = settings.clone();
    invalid["sigma_bytes"] = 0.into();
    assert!(net_shaper::evidence(&invalid, &data).is_err());
    let refused = rewrite(&data, |rows| {
        let sample = rows
            .iter_mut()
            .find(|r| r["event"]["kind"] == "sample")
            .unwrap();
        sample["event"]["noise"] = Value::Null;
        sample["event"]["outcome"] = "incomplete".into();
    });
    assert_eq!(
        net_shaper::evidence(&settings, &refused).err(),
        // A real refusal prefix is supported, but a failed draw followed by
        // successful input/slots is contradictory, not a lifecycle population.
        Some("net_shaper_incomplete_or_foreign_event")
    );
}
