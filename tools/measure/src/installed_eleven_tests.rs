//! Bounded diagnostic fixtures, not installed observations. Executed remotely.
use super::*;
use serde_json::{json, Value};

#[test]
fn b07_duplicate_manifest_map_keys_refuse_before_assessment() {
    let (dir, case, observation) = fixture(Work::BitTraps);
    let manifest = dir.path().join("manifest.json");
    let journal = dir.path().join("journal.json");
    let output = dir.path().join("receipts");
    let case = serde_json::to_string(&case).unwrap();
    let duplicate = case.replacen(
        "\"inputs\":{",
        "\"inputs\":{\"client_binary\":{\"path\":\"irrelevant\",\"sha256\":\"bad\"},",
        1,
    );
    fs::write(
        &manifest,
        format!("{{\"version\":1,\"cases\":[{duplicate}]}}"),
    )
    .unwrap();
    let bytes = serde_json::to_vec(&json!({"version":1,"observations":[observation]})).unwrap();
    fs::write(&journal, &bytes).unwrap();
    assert!(run(&manifest, &journal, &digest(&bytes), &output).is_err());
    assert!(!output.exists());
}

pub(super) fn fixture(work: Work) -> (tempfile::TempDir, Value, Value) {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let mut inputs = serde_json::Map::new();
    let mut bindings = serde_json::Map::new();
    for name in INPUT_NAMES {
        let bytes = match name {
            "client_config" => client_config(work),
            "relay_config" => relay_config(work),
            _ => format!("retained fixture {name}: not installed evidence\n"),
        };
        let path = dir.path().join(name);
        std::fs::write(&path, &bytes).unwrap();
        let hash = digest(bytes.as_bytes());
        inputs.insert(name.into(), json!({"path":path,"sha256":hash}));
        bindings.insert(name.into(), json!(hash));
    }
    let case = json!({"work":work,"run_id":"fixture-1","inputs":inputs});
    let observation = json!({
        "work":work,"law_work":work,"run_id":"fixture-1",
        "scope":"installed_observation","domain":"process_export",
        "consumer":work.consumer(),"bindings":bindings,
        "client_sent_bytes":64,"relay_received_bytes":64,
        "relay_sent_bytes":64,"client_received_bytes":64,
        "directions":[law_fixture(work),law_fixture(work)]
    });
    (dir, case, observation)
}

fn check(case: &Value, observation: &Value) -> Receipt {
    assess(
        &serde_json::from_value(case.clone()).unwrap(),
        Some(&serde_json::from_value(observation.clone()).unwrap()),
    )
}

#[test]
fn installed_eleven_each_work_positive_bounded_fixture() {
    for work in Work::ALL {
        let (_dir, case, observation) = fixture(work);
        let receipt = check(&case, &observation);
        if matches!(
            work,
            Work::LowProbabilityDetectionOnAwgn | Work::PoissonPacketChannels
        ) {
            // A positive classification fixture, NOT an invented physical caller.
            assert!(!receipt.pass);
            assert_eq!(receipt.scope, EvidenceScope::Refused);
            assert_eq!(
                receipt.reason,
                if work == Work::LowProbabilityDetectionOnAwgn {
                    "no_installed_awgn_consumer"
                } else {
                    "installed_owned_poisson_export_lacks_source_departure_samples"
                }
            );
        } else {
            assert!(receipt.bounded_law_pass, "{work:?}: {}", receipt.reason);
            assert_eq!(receipt.scope, EvidenceScope::Refused);
            assert_eq!(
                receipt.reason,
                "full_law_and_installed_custody_adapter_missing"
            );
        }
        assert!(!receipt.pass, "no full-law/custody adapter exists in V1");
        assert!(!receipt.release_accepted);
        assert_eq!(receipt.adapter_status, "gap");
        assert_eq!(receipt.adapter_gap, work.adapter_gap());
        assert_eq!(receipt.input_sha256.len(), INPUT_NAMES.len());
    }
}

#[test]
fn installed_eleven_actual_service_aggregate_cannot_substitute_for_byte_trace() {
    // Serialize the production API itself, not an invented per-byte export.
    // It is an aggregate (and currently has no installed binary emitter).
    let aggregate = aegis_core::carrier_runtime::service_observation();
    let raw = serde_json::to_value(aggregate).unwrap();
    assert!(raw.get("observation").is_some());
    let (_dir, case, mut observation) = fixture(Work::NetworkCalculus);
    observation["directions"] = json!([raw.clone(), raw]);
    let receipt = check(&case, &observation);
    assert!(!receipt.pass);
    assert!(!receipt.bounded_law_pass);
    assert_eq!(receipt.reason, "law_schema");
}

#[test]
fn installed_eleven_owned_poisson_terminal_json_is_not_a_source_or_service_law() {
    // Exact fields emitted by client main and server session/poisson_control.
    // These producer-shaped success records contain no source/departure times.
    let client = json!({"operation":"owned_poisson","authenticated":true,
        "installed_full_wide":false,"switched_carrier":false,"wire_records":64});
    let relay = json!({"operation":"owned_poisson","variant":"Insertion",
        "authenticated":true,"installed_full_wide":false,
        "switched_carrier":false,"wire_records":64});
    let (_dir, case, mut observation) = fixture(Work::PoissonPacketChannels);
    observation["directions"] = json!([client, relay]);
    let receipt = check(&case, &observation);
    assert!(!receipt.pass);
    assert!(!receipt.bounded_law_pass);
    assert_eq!(
        receipt.reason,
        "installed_owned_poisson_export_lacks_source_departure_samples"
    );
}

#[test]
fn installed_eleven_documented_owned_poisson_policy_uses_production_schema() {
    let guide = include_str!("../../../docs/research/installed-eleven-acceptance-plan.md");
    let policies: Vec<aegis_core::owned_poisson::OwnedPoissonPolicy> = guide
        .split("```json\n")
        .skip(1)
        .filter_map(|block| {
            let value: Value = serde_json::from_str(block.split("```").next().unwrap()).unwrap();
            value.get("body")?;
            Some(serde_json::from_value(value).unwrap())
        })
        .collect();
    assert_eq!(policies.len(), 1);
    policies[0].validate().unwrap();
}

#[test]
fn installed_eleven_each_work_rejects_binary_hash_substitution() {
    for work in Work::ALL {
        for role in ["client_binary", "relay_binary"] {
            let (_dir, case, observation) = fixture(work);
            let path = case["inputs"][role]["path"].as_str().unwrap();
            std::fs::write(path, b"substitution").unwrap();
            let receipt = check(&case, &observation);
            assert!(!receipt.pass);
            assert!(!receipt.bounded_law_pass);
            assert_eq!(receipt.scope, EvidenceScope::Refused);
            assert_eq!(receipt.reason, "input_hash_mismatch");
        }
    }
}

#[test]
fn installed_eleven_each_work_rejects_empty_journal() {
    for work in Work::ALL {
        let (_dir, case, _) = fixture(work);
        let receipt = assess(&serde_json::from_value(case).unwrap(), None);
        assert!(!receipt.pass);
        assert!(!receipt.bounded_law_pass);
        assert_eq!(receipt.reason, "missing_observation");
    }
}

#[test]
fn installed_eleven_each_work_never_promotes_source_or_model() {
    for work in Work::ALL {
        for scope in ["model_only", "source_only"] {
            let (_dir, case, mut observation) = fixture(work);
            observation["scope"] = json!(scope);
            let receipt = check(&case, &observation);
            assert!(!receipt.pass);
            assert!(!receipt.bounded_law_pass);
            assert_eq!(serde_json::to_value(receipt.scope).unwrap(), json!(scope));
        }
    }
}

#[test]
fn installed_eleven_each_work_rejects_foreign_work_receipt() {
    for (i, work) in Work::ALL.into_iter().enumerate() {
        for field in ["work", "law_work"] {
            let (_dir, case, mut observation) = fixture(work);
            observation[field] = json!(Work::ALL[(i + 1) % 11]);
            let receipt = check(&case, &observation);
            assert!(!receipt.pass);
            assert!(!receipt.bounded_law_pass);
            assert_eq!(receipt.reason, "foreign_work_or_run");
        }
    }
}

#[test]
fn installed_eleven_each_work_rejects_packet_symbol_confusion_and_small_sample() {
    for work in Work::ALL {
        let (_dir, case, mut observation) = fixture(work);
        observation["domain"] = json!("external_packets");
        assert!(!check(&case, &observation).bounded_law_pass);
        observation["domain"] = json!("process_export");
        observation["directions"] = json!([[], []]);
        assert!(!check(&case, &observation).bounded_law_pass);
    }
}

#[test]
fn installed_eleven_each_work_rejects_absent_consumer_and_stale_binding() {
    for work in Work::ALL {
        let (_dir, case, mut observation) = fixture(work);
        observation["consumer"] = json!("transport-lab");
        assert!(!check(&case, &observation).bounded_law_pass);
        observation["consumer"] = json!(work.consumer());
        observation["bindings"]["relay_config"] = json!("0".repeat(64));
        assert!(!check(&case, &observation).bounded_law_pass);
    }
}

#[test]
fn installed_eleven_each_implemented_law_rejects_corrupt_observation() {
    for work in Work::ALL {
        let (_dir, case, mut observation) = fixture(work);
        observation["directions"][0] = json!({"pass":true});
        assert!(!check(&case, &observation).bounded_law_pass);
    }
}

fn client_config(work: Work) -> String {
    match work {
        Work::NonStationaryBandits => {
            "[relay.endpoint_bandit.algorithm]\nalgorithm='sliding_window'\nrounds=64\nxi=1.0\n"
                .into()
        }
        Work::ErrorAndAttackTolerance | Work::CatastrophicCascade => {
            let policy = json!({
                "a":{"nodes":[0,1],"edges":[[0,1]]},
                "b":{"nodes":[0,1],"edges":[[0,1]]},
                "dependency_pairs":[[0,0],[1,1]],"endpoint_nodes":[0,1],
                "anchor_a":0,"anchor_b":0
            });
            toml::to_string(&json!({"relay":{"endpoint_bandit":{"dependency_policy":policy}}}))
                .unwrap()
        }
        Work::PoissonPacketChannels => "{}".into(),
        Work::LowProbabilityDetectionOnAwgn => "# no physical carrier\n".into(),
        _ => shaping_config("relay", work),
    }
}

fn relay_config(work: Work) -> String {
    if work.is_shaping() {
        shaping_config("transport", work)
    } else {
        "[transport]\n".into()
    }
}

fn shaping_config(parent: &str, work: Work) -> String {
    let settings = match work {
        Work::BitTraps => {
            json!({"slots":64,"cadence_ms":1,"io_timeout_ms":1,"queue_cap":64,"service":[[1,1],[2,1]]})
        }
        Work::PrivacyAgainstStatisticalInference => json!({
            "joint_counts":[[1]],"length_bin_upper":[1],
            "actions":[{"padded_bytes":1,"delay_ms":0},{"padded_bytes":2,"delay_ms":0}],
            "delay_cost_per_ms":1,"cost_budget":10,"optimizer_iterations":16,
            "optimizer_gap_millibits":1,"optimizer_timeout_ms":100,
            "buffer_bytes":16,"max_wire_bytes":1024,"io_timeout_ms":1,
            "session_timeout_ms":1000,"max_queue_delay_ms":100
        }),
        Work::RateDistortionForEncryptedTraffic => json!({
            "class_weights":[1],"client_to_server_counts":[[1,1]],"server_to_client_counts":[[1,1]],
            "target_classes":[],"unmatched_traffic_class":0,"policy_ack_class":0,
            "distortion_microunits":0,"optimizer_iterations":16,"optimizer_gap_millibits":1,
            "optimizer_timeout_ms":100,"buffer_bytes":128,"wire_batch_bytes":128,
            "max_wire_bytes":1024,"io_timeout_ms":1,"session_timeout_ms":1000,"max_queue_delay_ms":256
        }),
        Work::NetShaper => {
            json!({"slots":64,"cadence_ms":1,"window_ms":64,"io_timeout_ms":1,"queue_cap":8,"release_cap":16,"sigma_bytes":1,"rho_limit_n":"2048","rho_limit_d":"1"})
        }
        Work::MinimumEntropyCoupling => {
            json!({"tokens":[[97],[98]],"weights":[1,1],"capacity":2,"horizon":32,"max_records":4,"buffer_bytes":16,"max_wire_bytes":512,"io_timeout_ms":1,"session_timeout_ms":1000})
        }
        Work::NetworkCalculus => {
            json!({"burst_bytes":64,"arrival_rate_bytes_per_second":0,"service_rate_bytes_per_second":64,"service_latency_ns":2_000_000})
        }
        _ => unreachable!(),
    };
    let mut profile = json!({"payload_bytes":1024,"cadence_ms":1,"buffer_bytes":65536,
        "max_wire_bytes":1_048_576,"io_timeout_ms":1,"session_timeout_ms":5000,"max_queue_delay_ms":2000});
    profile[work.setting()] = settings;
    let mut config = json!({});
    config[parent] = json!({"authenticated_shaping":profile});
    toml::to_string(&config).unwrap()
}

#[test]
fn installed_eleven_individual_observed_law_mutations_refuse() {
    for work in Work::ALL {
        if matches!(
            work,
            Work::LowProbabilityDetectionOnAwgn | Work::PoissonPacketChannels
        ) {
            continue;
        }
        let (_dir, case, mut o) = fixture(work);
        let law = &mut o["directions"][0];
        match work {
            Work::BitTraps => law[0]["padding"] = json!(77),
            Work::NetShaper => law[0]["release"] = json!(77),
            Work::PrivacyAgainstStatisticalInference | Work::RateDistortionForEncryptedTraffic => {
                law["draws"][0] = json!([0, 77])
            }
            Work::MinimumEntropyCoupling => law[0] = json!(77),
            Work::NetworkCalculus => law[0]["flushed_ns"] = json!(u64::MAX),
            Work::NonStationaryBandits => law[0]["bonus"] = json!(77.0),
            Work::ErrorAndAttackTolerance | Work::CatastrophicCascade => {
                law[0]["observed_admitted"] = json!([77])
            }
            _ => unreachable!(),
        }
        let receipt = check(&case, &o);
        assert!(!receipt.bounded_law_pass, "{work:?}");
        assert_ne!(
            receipt.reason,
            "full_law_and_installed_custody_adapter_missing"
        );
    }
}

#[test]
fn installed_eleven_cli_empty_journal_writes_eleven_hashed_refusals_without_overwrite() {
    let (dir, case, _) = fixture(Work::BitTraps);
    let manifest = dir.path().join("manifest.json");
    let journal = dir.path().join("journal.json");
    let output = dir.path().join("output");
    std::fs::write(
        &manifest,
        serde_json::to_vec(&json!({"version":1,"cases":[case]})).unwrap(),
    )
    .unwrap();
    std::fs::write(&journal, b"").unwrap();
    assert!(run(&manifest, &journal, &digest(b""), &output).is_err());
    let summary: Value =
        serde_json::from_slice(&std::fs::read(output.join("summary.json")).unwrap()).unwrap();
    assert_eq!(summary["all_eleven_observed"], false);
    assert_eq!(summary["work_pass_count"], 0);
    assert_eq!(summary["receipt_sha256"].as_object().unwrap().len(), 11);
    for work in Work::ALL {
        let bytes = std::fs::read(output.join(format!("{}.json", work.slug()))).unwrap();
        assert_eq!(summary["receipt_sha256"][work.slug()], digest(&bytes));
        let receipt: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(receipt["pass"], false);
        assert_eq!(receipt["scope"], "refused");
        assert_eq!(
            receipt["manifest_sha256"],
            digest(&std::fs::read(&manifest).unwrap())
        );
    }
    let before = std::fs::read(output.join("summary.json")).unwrap();
    assert!(run(&manifest, &journal, &digest(b""), &output).is_err());
    assert_eq!(before, std::fs::read(output.join("summary.json")).unwrap());
}

#[test]
fn installed_eleven_cli_checks_journal_hash_duplicate_work_and_unknown_fields() {
    let (dir, case, o) = fixture(Work::BitTraps);
    let manifest = dir.path().join("manifest.json");
    let journal = dir.path().join("journal.json");
    std::fs::write(
        &manifest,
        serde_json::to_vec(&json!({"version":1,"cases":[case.clone()]})).unwrap(),
    )
    .unwrap();
    let bytes = serde_json::to_vec(&json!({"version":1,"observations":[o]})).unwrap();
    std::fs::write(&journal, &bytes).unwrap();
    let output = dir.path().join("wrong-hash");
    assert!(run(&manifest, &journal, &"0".repeat(64), &output).is_err());
    let receipt: Value =
        serde_json::from_slice(&std::fs::read(output.join("bit_traps.json")).unwrap()).unwrap();
    assert_eq!(
        receipt["reason"],
        "journal_missing_invalid_or_hash_mismatch"
    );
    std::fs::write(
        &manifest,
        serde_json::to_vec(&json!({"version":1,"cases":[case.clone(),case]})).unwrap(),
    )
    .unwrap();
    let duplicate_output = dir.path().join("duplicate");
    assert!(run(&manifest, &journal, &digest(&bytes), &duplicate_output).is_err());
    assert!(!duplicate_output.exists());
    assert!(
        serde_json::from_value::<Journal>(json!({"version":1,"observations":[],"pass":true}))
            .is_err()
    );
}

fn law_fixture(work: Work) -> Value {
    match work {
        Work::BitTraps => json!((0..64).map(|i| json!({"arrival":1,"service":1+i%2,"real":1,"padding":i%2,"pending":0})).collect::<Vec<_>>()),
        Work::NetShaper => json!((0..64).map(|i| json!({"query":8,"noise":if i%2==0 {-1} else {1},"release":if i%2==0 {7} else {9},"charged_n":2048,"charged_d":1})).collect::<Vec<_>>()),
        Work::PrivacyAgainstStatisticalInference | Work::RateDistortionForEncryptedTraffic => {
            let reference = json!([[0.5,0.5]]);
            let hash = digest(&serde_json::to_vec(&reference).unwrap());
            json!({"reference":reference,"draws":(0..64).map(|i| [0,i%2]).collect::<Vec<_>>(),"client_kernel_sha256":hash,"relay_kernel_sha256":hash})
        }
        Work::MinimumEntropyCoupling => json!((0..64).map(|i| i%2).collect::<Vec<_>>()),
        Work::NetworkCalculus => json!((0..64).map(|i| json!({"accepted_ns":i,"admitted_ns":i,"flushed_ns":i+1,"bytes":1})).collect::<Vec<_>>()),
        Work::NonStationaryBandits => json!((0..64).map(|i| json!({"arm":0,"outbound":1,"inbound":1,"reward":1,"effective_trials":i+1,"mean":1.0,"bonus":(((i+1) as f64).ln()/((i+1) as f64)).sqrt()})).collect::<Vec<_>>()),
        Work::ErrorAndAttackTolerance | Work::CatastrophicCascade => json!((0..64).map(|_| json!({"eligible":[0,1],"observed_admitted":[0,1]})).collect::<Vec<_>>()),
        Work::LowProbabilityDetectionOnAwgn => json!(vec![0.0; 64]),
        Work::PoissonPacketChannels => json!((0..64).map(|i| json!({"source_ns":i*1000,"departure_ns":i*1000+10,"source_sha256":digest(format!("{i}").as_bytes()),"received_sha256":digest(format!("{i}").as_bytes())})).collect::<Vec<_>>()),
    }
}
