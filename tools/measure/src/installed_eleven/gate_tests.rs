use super::*;

#[test]
fn strict_json_rejects_duplicate_keys_inside_maps() {
    assert!(strict_json::from_slice::<Value>(
        br#"{"bindings":{"client_binary":"a","client_binary":"b"}}"#
    )
    .is_err());
    assert!(strict_json::from_slice::<Value>(br#"{"directions":[{"x":1,"x":2}]}"#).is_err());
}

#[test]
fn acceptance_requires_every_common_gate() {
    use acceptance::{authorize, FullCriterionEvidence, Population, PrecisionResult};
    let evidence = || FullCriterionEvidence {
        work: Work::BitTraps,
        run_id: "synthetic".into(),
        preregistration_sha256: "a".repeat(64),
        population: Population {
            trials: (0..10)
                .map(|id| {
                    (
                        id,
                        match id {
                            8 => acceptance::TrialOutcome::Refused,
                            9 => acceptance::TrialOutcome::Unfinished,
                            _ => acceptance::TrialOutcome::Complete,
                        },
                    )
                })
                .collect(),
            started: 10,
            completed: 8,
            refused: 1,
            unfinished: 1,
            evaluated: 10,
        },
        precision: vec![PrecisionResult {
            metric: "conditional_service".into(),
            samples: 1000,
            achieved_half_width: 0.01,
        }],
    };
    let plan = preregistration::test_plan();
    assert!(authorize(Work::BitTraps, "synthetic", true, true, &plan, evidence()).is_ok());
    assert!(authorize(Work::BitTraps, "synthetic", false, true, &plan, evidence()).is_err());
    assert!(authorize(Work::BitTraps, "synthetic", true, false, &plan, evidence()).is_err());
    let mut omitted = evidence();
    omitted.population.evaluated = 8;
    assert!(authorize(Work::BitTraps, "synthetic", true, true, &plan, omitted).is_err());
    let mut wrong_plan = evidence();
    wrong_plan.preregistration_sha256 = "b".repeat(64);
    assert!(authorize(Work::BitTraps, "synthetic", true, true, &plan, wrong_plan).is_err());
    let mut imprecise = evidence();
    imprecise.precision[0].achieved_half_width = 0.11;
    assert!(authorize(Work::BitTraps, "synthetic", true, true, &plan, imprecise).is_err());
    let mut foreign_plan = preregistration::test_plan();
    foreign_plan.document.work = Work::NetShaper;
    assert!(authorize(
        Work::BitTraps,
        "synthetic",
        true,
        true,
        &foreign_plan,
        evidence()
    )
    .is_err());
    foreign_plan.document.work = Work::BitTraps;
    foreign_plan.document.run_id = "foreign".into();
    assert!(authorize(
        Work::BitTraps,
        "synthetic",
        true,
        true,
        &foreign_plan,
        evidence()
    )
    .is_err());
}

#[test]
fn forged_custody_signature_refuses() {
    assert!(custody::verify_signature(&[0; 32], b"synthetic", &"00".repeat(64)).is_err());
}

#[test]
fn preregistration_refuses_posthoc_and_diagnostic_defaults() {
    let mut p = preregistration::test_document();
    assert!(p.validate(Work::BitTraps, "synthetic", 100).is_ok());
    p.frozen_unix_ns = 100;
    assert!(p.validate(Work::BitTraps, "synthetic", 100).is_err());
    p.frozen_unix_ns = 1;
    p.metrics[0].planned_samples = 0;
    assert!(p.validate(Work::BitTraps, "synthetic", 100).is_err());
}

#[test]
fn preregistration_rejects_foreign_design_and_invalid_precision_or_power() {
    let original = serde_json::to_value(preregistration::test_document()).unwrap();
    for (field, value) in [
        ("work", serde_json::json!("net_shaper")),
        ("run_id", serde_json::json!("foreign")),
        ("reference_sha256", serde_json::json!("invalid")),
        ("directions", serde_json::json!([1, 0])),
        ("public_horizon_ns", serde_json::json!(0)),
        ("stopping_rule", serde_json::json!("stop_when_passing")),
        ("metrics", serde_json::json!([])),
    ] {
        let mut changed = original.clone();
        changed[field] = value;
        let p: preregistration::Document = serde_json::from_value(changed).unwrap();
        assert!(
            p.validate(Work::BitTraps, "synthetic", 100).is_err(),
            "{field}"
        );
    }
    for (field, value) in [
        ("planned_samples", serde_json::json!(0)),
        ("max_half_width", serde_json::json!(0.0)),
        ("effect_size", serde_json::json!(-0.1)),
        ("alpha", serde_json::json!(0.0)),
        ("power", serde_json::json!(1.0)),
        ("method", serde_json::json!("")),
    ] {
        let mut changed = original.clone();
        changed["metrics"][0][field] = value;
        let p: preregistration::Document = serde_json::from_value(changed).unwrap();
        assert!(
            p.validate(Work::BitTraps, "synthetic", 100).is_err(),
            "{field}"
        );
    }
    let mut p = preregistration::test_document();
    p.metrics[0].max_half_width = f64::NAN;
    assert!(p.validate(Work::BitTraps, "synthetic", 100).is_err());
}

fn privacy_rows(outcome: Option<&str>) -> Value {
    use aegis_core::traffic_privacy::research_export::{SCHEMA, VERSION};
    let mut events = vec![
        (0, serde_json::json!({"event":"started"})),
        (1, serde_json::json!({"event":"started"})),
    ];
    events.push((
        0,
        serde_json::json!({"event":"outcome","outcome":"complete"}),
    ));
    if let Some(outcome) = outcome {
        events.push((1, serde_json::json!({"event":"outcome","outcome":outcome})));
    }
    let raw: String = events
        .into_iter()
        .enumerate()
        .map(|(sequence, (session, observation))| {
            serde_json::to_string(&serde_json::json!({
            "schema":SCHEMA,"version":VERSION,"work":"privacy_against_statistical_inference",
            "domain":"inner_record","session":session,"sequence":sequence,"monotonic_ns":sequence,
            "direction":0,"observation":observation
        })).unwrap() + "\n"
        })
        .collect();
    serde_json::json!({"process_export_jsonl":raw})
}

#[test]
fn multiple_sessions_are_connected_but_never_pooled() {
    use aegis_core::traffic_privacy::research_export::ExportWork;
    let work = ExportWork::PrivacyAgainstStatisticalInference;
    let data = privacy_rows(Some("complete"));
    let sessions = privacy_export::sessions(&data, work).unwrap();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[&0].len(), 2);
    let results = privacy_export::diagnostic_sessions(&data, work, |rows| {
        assert!(rows.iter().all(|r| r.session == rows[0].session));
        Ok(rows.len())
    })
    .unwrap();
    assert_eq!(results, vec![2, 2]);
    for outcome in [None, Some("refused"), Some("cancelled")] {
        let data = privacy_rows(outcome);
        assert_eq!(privacy_export::sessions(&data, work).unwrap().len(), 2);
        assert!(privacy_export::diagnostic_sessions(&data, work, |_| Ok(())).is_err());
    }
    let raw = data["process_export_jsonl"].as_str().unwrap();
    let mut rows: Vec<Value> = raw
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    rows[3]["sequence"] = serde_json::json!(8);
    let changed: String = rows
        .iter()
        .map(|r| serde_json::to_string(r).unwrap() + "\n")
        .collect();
    assert!(
        privacy_export::sessions(&serde_json::json!({"process_export_jsonl":changed}), work)
            .is_err()
    );
}

#[test]
fn file_channel_reads_beyond_journal_cap_without_dropping_bytes() {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = dir.path().join("large.jsonl");
    let line = " ".repeat(1024 * 1024) + "{}\n";
    let mut file = File::create(&path).unwrap();
    let mut hasher = Sha256::new();
    for _ in 0..17 {
        file.write_all(line.as_bytes()).unwrap();
        hasher.update(line.as_bytes());
    }
    drop(file);
    let hash = format!("{:x}", hasher.finalize());
    let input = serde_json::json!({"export_file":{"path":path,"sha256":hash}});
    let mut count = 0;
    export_input::for_each_line(&input, "export_jsonl", "export_file", |_| {
        count += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(count, 17);
    let mut changed = input.clone();
    changed["export_file"]["sha256"] = serde_json::json!("0".repeat(64));
    assert!(
        export_input::for_each_line(&changed, "export_jsonl", "export_file", |_| Ok(())).is_err()
    );
    fs::write(&path, b"{}\n{}").unwrap();
    changed["export_file"]["sha256"] = serde_json::json!(digest(b"{}\n{}"));
    assert!(
        export_input::for_each_line(&changed, "export_jsonl", "export_file", |_| Ok(())).is_err()
    );
}

fn put(dir: &Path, name: &str, bytes: &[u8]) -> Artifact {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    Artifact {
        path,
        sha256: digest(bytes),
    }
}

fn seal(dir: &Path, case: &mut Case, document: &Value, key: &ring::signature::Ed25519KeyPair) {
    let bytes = serde_json::to_vec(document).unwrap();
    let artifact = put(dir, "custody-document.json", &bytes);
    let envelope = serde_json::json!({"version":1,
        "document":{"path":artifact.path,"sha256":artifact.sha256},
        "signature_ed25519":privacy_export::hex(key.sign(&bytes).as_ref())});
    case.custody = Some(put(
        dir,
        "custody-seal.json",
        &serde_json::to_vec(&envelope).unwrap(),
    ));
}

fn signed_fixture(
    work: Work,
    prepare: impl FnOnce(&Path, &mut Case, &mut Observation),
) -> (
    tempfile::TempDir,
    Case,
    Observation,
    custody::Trust,
    ring::signature::Ed25519KeyPair,
    Value,
    Value,
) {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let (dir, case_json, observation_json) = tests::fixture(work);
    let mut case: Case = serde_json::from_value(case_json).unwrap();
    let mut observation: Observation = serde_json::from_value(observation_json).unwrap();
    prepare(dir.path(), &mut case, &mut observation);
    let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let trust = custody::Trust::parse(
        &privacy_export::hex(key.public_key().as_ref()),
        &"c".repeat(40),
    )
    .unwrap();
    let mut plan = serde_json::to_value(preregistration::test_document()).unwrap();
    plan["work"] = serde_json::json!(work);
    plan["run_id"] = serde_json::json!(case.run_id);
    case.preregistration = Some(put(
        dir.path(),
        "plan.json",
        &serde_json::to_vec(&plan).unwrap(),
    ));
    // Synthetic classic PCAP: one byte, one record, no real traffic/payload.
    let mut pcap = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    for n in [0u32, 0, 65535, 147, 2, 0, 1, 1] {
        pcap.extend(n.to_le_bytes());
    }
    pcap.push(0);
    let pcap = put(dir.path(), "synthetic.pcap", &pcap);
    let mut processes = Vec::new();
    let mut captures = Vec::new();
    for role in ["client", "relay"] {
        let package = put(
            dir.path(),
            &format!("{role}.deb"),
            b"synthetic package identity only",
        );
        processes.push(serde_json::json!({"role":role,"host_id_sha256":"d".repeat(64),
            "boot_id_sha256":"e".repeat(64),"pid":10,"process_start_ticks":20,
            "observed_from_unix_ns":1,"observed_until_unix_ns":4_000_000_000u64,
            "executable_sha256":case.inputs[&format!("{role}_binary")].sha256,
            "config_sha256":case.inputs[&format!("{role}_config")].sha256,
            "package":{"path":package.path,"sha256":package.sha256},"installed_package_sha256":package.sha256}));
        captures.push(
            serde_json::json!({"role":role,"host_id_sha256":"d".repeat(64),
            "boot_id_sha256":"e".repeat(64),"pid":10,"process_start_ticks":20,
            "started_unix_ns":100,"ended_unix_ns":4_000_000_000u64,"dropped_packets":0,"packets":1,
            "file":{"path":pcap.path,"sha256":pcap.sha256}}),
        );
    }
    let inventory = serde_json::json!({"schema":"aegis.installed-inventory","version":1,
        "work":case.work,"run_id":case.run_id,"commit":trust.commit,"peers":processes});
    let capture = serde_json::json!({"schema":"aegis.installed-capture","version":1,
        "work":case.work,"run_id":case.run_id,"peers":captures});
    for (name, value) in [("inventory", inventory), ("capture", capture.clone())] {
        let artifact = put(dir.path(), name, &serde_json::to_vec(&value).unwrap());
        observation
            .bindings
            .insert(name.into(), artifact.sha256.clone());
        case.inputs.insert(name.into(), artifact);
    }
    let document = serde_json::json!({"schema":"aegis.installed-custody","version":1,
        "work":case.work,"run_id":case.run_id,"commit":trust.commit,
        "started_unix_ns":1_000_000_000u64,"ended_unix_ns":3_000_000_000u64,
        "registered_unix_ns":1,"preregistration_sha256":case.preregistration.as_ref().unwrap().sha256,
        "bindings":observation.bindings,"direction_sha256":observation.directions.iter()
            .map(|d| digest(&serde_json::to_vec(d).unwrap())).collect::<Vec<_>>(),
        "process_export_sha256":observation.process_export.as_ref().map(|a| &a.sha256),
        "application_bytes":[64,64,64,64],"complete_interval":true,
        "population":[{"id":0,"outcome":"complete"},{"id":1,"outcome":"refused"},{"id":2,"outcome":"unfinished"}]});
    seal(dir.path(), &mut case, &document, &key);
    (dir, case, observation, trust, key, document, capture)
}

#[test]
fn signed_synthetic_custody_and_full_gate_reject_tampering_and_omissions() {
    use ring::signature::Ed25519KeyPair;
    let (dir, mut case, mut observation, trust, key, document, capture) =
        signed_fixture(Work::BitTraps, |_, _, _| {});
    let verified = custody::verify(&case, &observation, Some(&trust)).unwrap();
    assert_eq!(verified.population.refused, 1);
    assert_eq!(verified.population.unfinished, 1);
    assert!(custody::verify(&case, &observation, None).is_err());
    let receipt = assess_with_trust(&case, Some(&observation), Some(&trust));
    assert!(receipt.custody_valid);
    assert!(
        !receipt.pass,
        "custody and diagnostics alone are not the full criterion"
    );
    assert_eq!(receipt.acceptance_reason, "export_input_schema");
    let evidence = || acceptance::FullCriterionEvidence {
        work: case.work,
        run_id: case.run_id.clone(),
        preregistration_sha256: verified.plan.sha256.clone(),
        population: acceptance::Population {
            trials: verified.population.trials.clone(),
            started: 3,
            completed: 1,
            refused: 1,
            unfinished: 1,
            evaluated: 3,
        },
        precision: vec![acceptance::PrecisionResult {
            metric: "conditional_service".into(),
            samples: 1000,
            achieved_half_width: 0.01,
        }],
    };
    let mut receipt = receipt;
    let mut omitted = evidence();
    omitted.population.trials.remove(&1);
    assert!(authorize_pass(&mut receipt, &verified, omitted).is_err());
    assert!(!receipt.pass);
    authorize_pass(&mut receipt, &verified, evidence()).unwrap();
    assert!(
        receipt.pass,
        "synthetic typed full criterion exercises only the shared mechanism"
    );
    for (field, value) in [
        ("commit", serde_json::json!("f".repeat(40))),
        ("registered_unix_ns", serde_json::json!(2_000_000_000u64)),
        ("complete_interval", serde_json::json!(false)),
        ("population", serde_json::json!([])),
        ("unknown", serde_json::json!(true)),
    ] {
        let mut changed = document.clone();
        changed[field] = value;
        seal(dir.path(), &mut case, &changed, &key);
        assert!(
            custody::verify(&case, &observation, Some(&trust)).is_err(),
            "{field}"
        );
    }
    // Even a consistently rehashed envelope cannot forge an observer signature.
    let impostor = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
    seal(dir.path(), &mut case, &document, &impostor);
    assert!(custody::verify(&case, &observation, Some(&trust)).is_err());
    // Correct signer, but contradictory capture/process identity still refuses.
    let mut changed_capture = capture;
    changed_capture["peers"][0]["pid"] = serde_json::json!(11);
    let artifact = put(
        dir.path(),
        "capture",
        &serde_json::to_vec(&changed_capture).unwrap(),
    );
    let mut changed = document;
    changed["bindings"]["capture"] = serde_json::json!(artifact.sha256);
    observation
        .bindings
        .insert("capture".into(), artifact.sha256.clone());
    case.inputs.insert("capture".into(), artifact);
    seal(dir.path(), &mut case, &changed, &key);
    assert!(custody::verify(&case, &observation, Some(&trust)).is_err());
}

fn bind_shaping_fixture(
    dir: &Path,
    case: &mut Case,
    observation: &mut Observation,
    settings: Value,
    data: Value,
) {
    let mut profile =
        config(case, "client_config").unwrap()["relay"]["authenticated_shaping"].clone();
    // Match the imported fixture's timeout in its containing local envelope;
    // keep the full production validation, rather than bypassing its refusal.
    profile["io_timeout_ms"] = settings["io_timeout_ms"].clone();
    profile[case.work.setting()] = settings;
    let full: aegis_core::carrier_runtime::PrivacySettings = decode(&profile).unwrap();
    full.validate().unwrap();
    for (role, parent) in [("client", "relay"), ("relay", "transport")] {
        let mut config = serde_json::json!({});
        config[parent] = serde_json::json!({"authenticated_shaping":profile});
        let name = format!("{role}_config");
        let artifact = put(dir, &name, toml::to_string(&config).unwrap().as_bytes());
        observation
            .bindings
            .insert(name.clone(), artifact.sha256.clone());
        case.inputs.insert(name, artifact);
    }
    observation.directions = [data.clone(), data];
}

pub(super) fn assert_native_lifecycle_reaches_refusing_core(
    work: Work,
    settings: Value,
    data: Value,
    missing_direction: Value,
) {
    let (_dir, case, observation, trust, _, _, _) = signed_fixture(work, |dir, case, o| {
        bind_shaping_fixture(dir, case, o, settings.clone(), data);
    });
    let verified = custody::verify(&case, &observation, Some(&trust)).unwrap();
    assert_eq!(
        acceptance::full_criterion(&case, &observation, &verified).err(),
        Some("insufficient_draw_population")
    );
    let (_dir, case, observation, trust, _, _, _) = signed_fixture(work, |dir, case, o| {
        bind_shaping_fixture(dir, case, o, settings, missing_direction);
    });
    let verified = custody::verify(&case, &observation, Some(&trust)).unwrap();
    let reason = acceptance::full_criterion(&case, &observation, &verified)
        .err()
        .unwrap();
    assert_ne!(reason, "insufficient_draw_population");
}

#[tokio::test(start_paused = true)]
async fn b07_integrated_stochastic_proofs_with_signed_custody_still_refuse_full_criterion() {
    use aegis_core::research_export::ResearchWork;
    let (settings, conditional) = bit_traps::tests::fixture(false);
    assert!(bit_traps::evidence(&settings, &conditional)
        .unwrap()
        .conditional
        .is_some());
    let (net_settings, mut tails) = raw_export_tests::fixture(ResearchWork::NetShaper).await;
    // Explicitly loose synthetic diagnostic limits, NOT a KVM design or changed
    // production threshold. They exercise the successful *partial* proof arm.
    tails["tail_plan"] = serde_json::json!({"cutoffs":[-8,0,8],"min_samples":128,
        "family_error":0.05,"max_half_width":0.9,"max_deviation":0.9});
    assert!(net_shaper::evidence(&net_settings, &tails)
        .unwrap()
        .tails
        .is_some());
    for (work, settings, data, reason) in [
        (
            Work::BitTraps,
            settings,
            conditional,
            "peer_session_retry_failed_lifecycle_missing",
        ),
        (
            Work::NetShaper,
            net_settings,
            tails,
            "reservation_session_retry_failed_lifecycle_missing",
        ),
    ] {
        let (_dir, case, observation, trust, _, _, _) = signed_fixture(work, |dir, case, o| {
            let mut file_input = data;
            let text = file_input
                .as_object_mut()
                .unwrap()
                .remove("export_jsonl")
                .unwrap();
            let export = put(dir, "complete-raw.jsonl", text.as_str().unwrap().as_bytes());
            file_input["export_file"] =
                serde_json::json!({"path":export.path,"sha256":export.sha256});
            bind_shaping_fixture(dir, case, o, settings, file_input);
        });
        let verified = custody::verify(&case, &observation, Some(&trust)).unwrap();
        assert_eq!(
            acceptance::full_criterion(&case, &observation, &verified).err(),
            Some(reason)
        );
        let receipt = assess_with_trust(&case, Some(&observation), Some(&trust));
        assert!(
            receipt.bounded_law_pass && receipt.custody_valid,
            "{}",
            receipt.reason
        );
        assert!(!receipt.pass && !receipt.release_accepted);
        assert_eq!(receipt.acceptance_reason, reason);
    }
}

fn synthetic_nc_ranges() -> Value {
    use aegis_core::research_export::{
        Boundary, Event, ExportRow, Outcome, ResearchWork, SCHEMA, VERSION,
    };
    let mut events = Vec::new();
    for offset in 0..64 {
        for boundary in [Boundary::Accepted, Boundary::Admitted, Boundary::Flushed] {
            events.push(Event::Range {
                boundary,
                offset,
                bytes: 1,
                residence_cap_ns: 2_000_000_000,
            });
        }
    }
    events.push(Event::End {
        outcome: Outcome::Complete,
        source_eof: true,
        pending: 0,
    });
    let text: String = events
        .into_iter()
        .enumerate()
        .map(|(sequence, event)| {
            serde_json::to_string(&ExportRow {
                schema: SCHEMA.into(),
                version: VERSION,
                work: ResearchWork::NetworkCalculus,
                stream: 0,
                sequence: sequence as u64,
                monotonic_ns: sequence as u64 * 1000,
                event,
            })
            .unwrap()
                + "\n"
        })
        .collect();
    serde_json::json!({"export_jsonl":text})
}

#[test]
fn b07_integrated_nc_local_scope_and_normalized_bandit_refuse_missing_observer_joins() {
    for (work, reason) in [
        (
            Work::NetworkCalculus,
            "network_calculus_frozen_workload_stream_trial_join_and_failed_cap_custody_missing",
        ),
        (
            Work::NonStationaryBandits,
            "bandit_raw_process_export_required",
        ),
    ] {
        let (_dir, case, observation, trust, _, _, _) = signed_fixture(work, |_, _, o| {
            if work == Work::NetworkCalculus {
                o.directions = [synthetic_nc_ranges(), synthetic_nc_ranges()];
            }
        });
        let receipt = assess_with_trust(&case, Some(&observation), Some(&trust));
        assert!(
            receipt.bounded_law_pass && receipt.custody_valid,
            "{}",
            receipt.reason
        );
        assert!(!receipt.pass);
        assert_eq!(receipt.acceptance_reason, reason);
        assert!(!receipt.acceptance_reason.contains("lower_service"));
    }
}

#[test]
fn b07_integrated_poisson_diagnostic_reaches_common_custody_but_not_paper_pass() {
    let input = poisson_packet_channels::tests::fixture();
    assert!(poisson_packet_channels::diagnose(&input).is_ok());
    let (dir, mut case, observation, trust, key, document, _) =
        signed_fixture(Work::PoissonPacketChannels, |_, _, o| {
            o.directions = [input.clone(), input];
        });
    let receipt = assess_with_trust(&case, Some(&observation), Some(&trust));
    assert!(
        receipt.bounded_law_pass && receipt.custody_valid,
        "{}",
        receipt.reason
    );
    assert!(!receipt.pass && !receipt.release_accepted);
    assert_eq!(
        receipt.acceptance_reason,
        "poisson_complete_source_service_decode_control_and_capture_custody_missing"
    );
    let no_anchor = assess_with_trust(&case, Some(&observation), None);
    assert!(no_anchor.bounded_law_pass && !no_anchor.custody_valid && !no_anchor.pass);
    assert_eq!(
        no_anchor.acceptance_reason,
        "custody_independent_trust_anchor_missing"
    );
    let mut changed = document;
    changed["registered_unix_ns"] = serde_json::json!(2_000_000_000u64);
    seal(dir.path(), &mut case, &changed, &key);
    assert!(!assess_with_trust(&case, Some(&observation), Some(&trust)).pass);
}

#[test]
fn b07_signed_poisson_service_and_retained_pcap_custody_are_checked_not_promoted() {
    let input = poisson_packet_channels::tests::fixture();
    let (dir, mut case, observation, trust, key, mut document, _) =
        signed_fixture(Work::PoissonPacketChannels, |_, _, o| {
            o.directions = [input.clone(), input.clone()];
        });
    let experiment = &input["experiment"];
    let service = put(
        dir.path(),
        "independent-service.jsonl",
        experiment["independent_service_jsonl"]
            .as_str()
            .unwrap()
            .as_bytes(),
    );
    let captures: Vec<_> = experiment["captures"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let hex = c["pcap_hex"].as_str().unwrap();
            let bytes: Vec<_> = (0..hex.len())
                .step_by(2)
                .map(|j| u8::from_str_radix(&hex[j..j + 2], 16).unwrap())
                .collect();
            put(dir.path(), &format!("retained-{i}.pcap"), &bytes)
        })
        .collect();
    let direction = serde_json::json!({"independent_service":service,"captures":captures});
    document["work_evidence"] = serde_json::json!({"work":"poisson_packet_channels",
        "directions":[direction.clone(),direction]});
    seal(dir.path(), &mut case, &document, &key);
    let verified = custody::verify(&case, &observation, Some(&trust)).unwrap();
    assert_eq!(
        acceptance::full_criterion(&case, &observation, &verified).err(),
        Some("poisson_complete_source_service_decode_control_and_capture_custody_missing")
    );
    assert!(!assess_with_trust(&case, Some(&observation), Some(&trust)).pass);

    // Even an independently signed but wrong retained file cannot replace the
    // service samples/packet bytes checked by the actual finite-law adapter.
    let wrong = put(
        dir.path(),
        "wrong-service.jsonl",
        b"different observer bytes\n",
    );
    document["work_evidence"]["directions"][0]["independent_service"] =
        serde_json::to_value(wrong).unwrap();
    seal(dir.path(), &mut case, &document, &key);
    let verified = custody::verify(&case, &observation, Some(&trust)).unwrap();
    assert_eq!(
        acceptance::full_criterion(&case, &observation, &verified).err(),
        Some("poisson_independent_custody_binding")
    );
    document["work_evidence"]["directions"][0]["independent_service"] =
        serde_json::to_value(&service).unwrap();
    let wrong = put(dir.path(), "wrong.pcap", b"not the retained pcap");
    document["work_evidence"]["directions"][1]["captures"][0] =
        serde_json::to_value(wrong).unwrap();
    seal(dir.path(), &mut case, &document, &key);
    let verified = custody::verify(&case, &observation, Some(&trust)).unwrap();
    assert_eq!(
        acceptance::full_criterion(&case, &observation, &verified).err(),
        Some("poisson_independent_custody_binding")
    );

    // Mutating the work contract without re-signing is rejected at custody.
    document["work_evidence"]["directions"][0]["independent_service"] = serde_json::json!({
        "path": service.path, "sha256": "f".repeat(64)
    });
    let bytes = serde_json::to_vec(&document).unwrap();
    let replacement = put(dir.path(), "unsealed-document", &bytes);
    let seal_bytes = fs::read(&case.custody.as_ref().unwrap().path).unwrap();
    let mut envelope: Value = serde_json::from_slice(&seal_bytes).unwrap();
    envelope["document"] = serde_json::to_value(replacement).unwrap();
    case.custody = Some(put(
        dir.path(),
        "unsealed-envelope",
        &serde_json::to_vec(&envelope).unwrap(),
    ));
    assert_eq!(
        custody::verify(&case, &observation, Some(&trust)).err(),
        Some("custody_signature_invalid")
    );
}

#[tokio::test]
async fn b07_integrated_native_bandit_replay_is_not_independent_listener_evidence() {
    use aegis_client::{
        endpoint_learner::{EndpointLearner, Registry},
        relay_endpoint_policy::EndpointId,
        routing_export::RoutingExport,
    };
    use aegis_core::{
        brain::recent_routes::paper_bandit::PaperAlgorithm,
        routing_export::{ExportConfig, Work as RawWork},
        RelayEndpointBanditSettings,
    };
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };
    let (_dir, case, observation, trust, _, _, _) =
        signed_fixture(Work::NonStationaryBandits, |dir, case, o| {
            let path = dir.join("native-bandit.jsonl");
            let config = ExportConfig {
                path: path.clone(),
                max_bytes: 1_048_576,
                works: vec![RawWork::NonStationaryBandits],
            };
            let policy = RelayEndpointBanditSettings {
                algorithm: PaperAlgorithm::SlidingWindow {
                    rounds: 16,
                    xi: 1.0,
                },
                max_profiles: 4,
                max_contexts_per_profile: 4,
                pre_auth_block_ms: 1000,
                dependency_policy: None,
                topology_snapshot: None,
            };
            let state = Registry::default()
                .admit([1; 32], [2; 32], &policy)
                .unwrap();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
            let learner = EndpointLearner::from_admitted(
                state,
                vec![EndpointId(0), EndpointId(1)],
                policy.clone(),
                [1; 32],
                deadline,
                2,
            )
            .with_research_export(Arc::new(RoutingExport::open(&config).unwrap()));
            for _ in 0..64 {
                let ranked = learner
                    .rank(&[EndpointId(0), EndpointId(1)], Instant::now())
                    .unwrap();
                let ticket = learner.begin_attempt(ranked[0], deadline).unwrap();
                ticket.accepted_sent();
                ticket.observed_response();
            }
            let bytes = fs::read(&path).unwrap();
            o.process_export = Some(Artifact {
                path,
                sha256: digest(&bytes),
            });
            let client = serde_json::json!({"research":{"routing":config},"relay":{
                "endpoint_bandit":policy,"endpoints":[{},{}]}});
            let artifact = put(
                dir,
                "client_config",
                toml::to_string(&client).unwrap().as_bytes(),
            );
            o.bindings
                .insert("client_config".into(), artifact.sha256.clone());
            case.inputs.insert("client_config".into(), artifact);
        });
    let receipt = assess_with_trust(&case, Some(&observation), Some(&trust));
    assert!(
        receipt.bounded_law_pass && receipt.custody_valid,
        "{}",
        receipt.reason
    );
    assert!(!receipt.pass && !receipt.release_accepted);
    assert_eq!(
        receipt.acceptance_reason,
        "bandit_independent_listener_churn_trial_join_precision_and_native_wire_gate_missing"
    );
}

#[test]
fn b07_synthetic_full_evidence_common_pass_and_each_predicate_refusal() {
    // These are internal typed mock FULL criteria, deliberately not outputs of
    // the five partial paper adapters. All common gates are real production
    // checks; no test-only production acceptance branch or JSON pass flag exists.
    let work = Work::BitTraps;
    let (_dir, case, observation, trust, _, _, _) = signed_fixture(work, |_, _, _| {});
    let verified = custody::verify(&case, &observation, Some(&trust)).unwrap();
    let evidence = || acceptance::FullCriterionEvidence {
        work,
        run_id: case.run_id.clone(),
        preregistration_sha256: verified.plan.sha256.clone(),
        population: acceptance::Population {
            trials: verified.population.trials.clone(),
            started: 3,
            completed: 1,
            refused: 1,
            unfinished: 1,
            evaluated: 3,
        },
        precision: vec![acceptance::PrecisionResult {
            metric: "conditional_service".into(),
            samples: 1000,
            achieved_half_width: 0.01,
        }],
    };
    let receipt = || {
        let r = assess_with_trust(&case, Some(&observation), Some(&trust));
        assert!(!r.pass);
        assert!(r.bounded_law_pass && r.custody_valid);
        r
    };
    let mut positive = receipt();
    authorize_pass(&mut positive, &verified, evidence()).unwrap();
    assert!(positive.pass && positive.release_accepted);
    assert_eq!(positive.scope, EvidenceScope::InstalledObservation);
    for mutation in 0..9 {
        let mut r = receipt();
        let mut e = evidence();
        match mutation {
            0 => r.custody_valid = false,
            1 => r.bounded_law_pass = false,
            2 => e.preregistration_sha256 = "f".repeat(64),
            3 => {
                e.population.trials.remove(&1);
            }
            4 => e.population.evaluated = 2,
            5 => e.precision[0].achieved_half_width = 0.03,
            6 => e.precision[0].samples = 999,
            7 => e.precision[0].metric = "foreign".into(),
            _ => e.run_id = "foreign".into(),
        }
        assert!(
            authorize_pass(&mut r, &verified, e).is_err(),
            "{work:?}/{mutation}"
        );
        assert!(!r.pass && !r.release_accepted);
    }
}
