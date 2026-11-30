//! Synthetic measurement contracts; never installed evidence.
use super::*;
use aegis_core::traffic_privacy::{
    channel_calibration::{
        profile_sha256, CalibrationArtifact, Direction, Purpose, ReadBinReceipt, Scope,
    },
    general_coupling::{FiniteDistribution, GeneralCoverByteCodec},
    rate_distortion::FiniteSamplerLaw,
};
use rand::{rngs::StdRng, SeedableRng};
use serde_json::json;

// Explicit test calculator only; never the production dispatcher or authorizer.
// The signed end-to-end regression below must refuse the same synthetic JSON.
fn synthetic_criterion(
    observation: &Observation,
    plan: &preregistration::VerifiedPlan,
) -> Result<acceptance::FullCriterionEvidence, &'static str> {
    let case = Case {
        work: observation.work,
        run_id: observation.run_id.clone(),
        inputs: BTreeMap::new(),
        custody: None,
        preregistration: Some(Artifact {
            path: PathBuf::from("synthetic-plan-not-read"),
            sha256: plan.sha256.clone(),
        }),
    };
    let custody = custody::VerifiedCustody {
        sha256: "0".repeat(64),
        plan: preregistration::VerifiedPlan {
            sha256: plan.sha256.clone(),
            document: serde_json::from_value(serde_json::to_value(&plan.document).unwrap())
                .unwrap(),
        },
        population: acceptance::Population {
            trials: BTreeMap::new(),
            started: 0,
            completed: 0,
            refused: 0,
            unfinished: 0,
            evaluated: 0,
        },
        work_evidence: None,
    };
    let _ = (case, custody);
    privacy_criterion::synthetic::full(observation.work, observation, plan)
}

#[test]
fn e3_missing_client_export_is_specific_for_all_three_works() {
    for work in [
        Work::PrivacyAgainstStatisticalInference,
        Work::RateDistortionForEncryptedTraffic,
        Work::MinimumEntropyCoupling,
    ] {
        let observation: Observation = serde_json::from_value(serde_json::json!({
            "work":work,"law_work":work,"run_id":"synthetic","scope":"installed_observation",
            "domain":"process_export","consumer":"synthetic","bindings":{},
            "client_sent_bytes":1,"relay_received_bytes":1,"relay_sent_bytes":1,"client_received_bytes":1,
            "directions":[{},{}]
        })).unwrap();
        let mut plan = preregistration::test_plan();
        plan.document.work = work;
        assert_eq!(
            synthetic_criterion(&observation, &plan).err(),
            Some("client_export_missing")
        );
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    bundle: Value,
    peers: [Value; 2],
    calibration: [Value; 2],
    o: Observation,
    plan: preregistration::VerifiedPlan,
}
impl Fixture {
    fn artifact(&self, name: &str, value: &Value) -> Value {
        let path = self._dir.path().join(name);
        let bytes = serde_json::to_vec(value).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        json!({"path":path,"sha256":digest(&bytes)})
    }
    fn update(&mut self, freeze: bool) {
        let laws: [Option<FiniteSamplerLaw>; 2] =
            serde_json::from_value(self.bundle["reference"]["laws"].clone()).unwrap();
        let hashes: Vec<_> = laws
            .iter()
            .map(|l| l.as_ref().map(|l| digest(&serde_json::to_vec(l).unwrap())))
            .collect();
        for i in 0..2 {
            self.peers[i]["sampler_law_sha256"] = json!(hashes);
            self.bundle["peers"][i] = self.artifact(&format!("peer-{i}.json"), &self.peers[i]);
            if !self.bundle["split"]["calibration"].is_null() {
                self.bundle["split"]["calibration"][i] =
                    self.artifact(&format!("cal-{i}.json"), &self.calibration[i]);
            }
        }
        let delivered = |i: usize, d: usize| {
            self.peers[i]["trials"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|t| t["directions"][d]["records"].as_array().unwrap())
                .filter(|r| r["stage"] == "authenticated" && r["kind"] == "data")
                .map(|r| r["data_bytes"].as_u64().unwrap())
                .sum()
        };
        self.o.client_sent_bytes = delivered(1, 0);
        self.o.relay_received_bytes = self.o.client_sent_bytes;
        self.o.relay_sent_bytes = delivered(0, 1);
        self.o.client_received_bytes = self.o.relay_sent_bytes;
        if freeze {
            let [workload, reference, split, strata] =
                privacy_criterion::synthetic::frozen_hashes(&self.bundle);
            self.plan.document.workload_sha256 = workload;
            self.plan.document.reference_sha256 = reference;
            self.plan.document.split_sha256 = split;
            self.plan.document.strata_sha256 = strata;
        }
        let a = self.artifact("acceptance.json", &self.bundle);
        self.o.directions = [
            json!({"privacy_acceptance_file":a}),
            json!({"privacy_acceptance_file":a}),
        ];
    }
    fn result(&self) -> Result<acceptance::FullCriterionEvidence, &'static str> {
        synthetic_criterion(&self.o, &self.plan)
    }
}
fn metric(name: String, n: u64) -> preregistration::Metric {
    let unit = if name.starts_with("sampler/") {
        "runtime_draws_in_direction_row"
    } else if name.starts_with("calibration/") {
        "heldout_independent_calibration_units_in_direction"
    } else if name.starts_with("wasserstein/") {
        "actual_reads_in_direction_class"
    } else if name.starts_with("conditional_codec/") {
        "codec_steps_in_direction_state"
    } else if name.starts_with("conditional_emitted/") {
        "emitted_tokens_in_direction_state"
    } else {
        "minimum_heldout_units_and_runtime_row_draws"
    };
    serde_json::from_value(json!({"metric":name,"sample_unit":unit,
        "planned_samples":n,"max_half_width":0.5,"acceptance_limit":0.5,"effect_size":1.0,
        "alpha":0.05,"power":0.9,"method":"finite_multinomial_hoeffding_union_v1"}))
    .unwrap()
}
fn fixture(work: Work, conditional: bool) -> Fixture {
    let mut profile = privacy_export_tests::profile(work, conditional);
    if let Some(l) = profile.liu_channel.as_mut() {
        l.distortion_microunits = 1_000_000;
    }
    let profile_value = serde_json::to_value(&profile).unwrap();
    let profile_hash = digest(&serde_json::to_vec(&profile).unwrap());
    let workload = json!({"synthetic":true});
    let workload_hash: [u8; 32] =
        sha2::Sha256::digest(serde_json::to_vec(&workload).unwrap()).into();
    let mec = work == Work::MinimumEntropyCoupling;
    let liu = work == Work::RateDistortionForEncryptedTraffic;
    let y = if liu { 2 } else { 1 };
    let law = FiniteSamplerLaw {
        version: 1,
        denominator: 1 << 53,
        rows: y,
        outputs: y,
        secrets: 1,
        exact_threshold_sampler: false,
        active_rows: vec![true; y],
        counts: if liu {
            vec![1 << 53, 0, 0, 1 << 53]
        } else {
            vec![1 << 53]
        },
        optimization_probabilities: if liu {
            vec![1.0, 0.0, 0.0, 1.0]
        } else {
            vec![1.0]
        },
        input_joint: vec![1.0 / y as f64; y],
        costs: if liu {
            vec![0.0, 1.0, 1.0, 0.0]
        } else {
            vec![0.0]
        },
        allowed: vec![true; y * y],
        leakage_bits: 0.0,
        expected_cost: 0.0,
        maximum_row_tv_discrepancy: 0.0,
        rigorous_interval_certificate: false,
    };
    let laws = if mec {
        json!([null, null])
    } else {
        json!([law, law])
    };
    let runtime_unit = "03".repeat(32);
    let ctx = if liu {
        json!({"purpose":"traffic","host":"fixture.invalid","port":443,"transport":"tcp","class":0})
    } else {
        Value::Null
    };
    let ctx_typed: Option<aegis_core::traffic_privacy::liu_channel::BoundContext> =
        serde_json::from_value(ctx.clone()).unwrap();
    let admission = if liu {
        json!({"context":ctx,"peer_context_sha256":digest(&serde_json::to_vec(&ctx_typed.unwrap()).unwrap()),
        "open_ns":1,"admitted_ns":2,"target_dial_ns":3})
    } else {
        Value::Null
    };
    let mut f=Fixture {_dir:tempfile::tempdir_in(".").unwrap(),bundle:json!({"schema":"aegis.privacy-acceptance","version":1,
        "work":work,"run_id":"synthetic","workload":workload,"reference":{"profile":profile_value,"laws":laws},
        "split":{"calibration":if mec{Value::Null}else{json!([null,null])},"runtime_units":[runtime_unit]},
        "trials":[{"id":0,"unit_sha256":runtime_unit,"context":ctx}],"peers":[null,null]}),
        peers:[Value::Null,Value::Null],calibration:[Value::Null,Value::Null],
        o:serde_json::from_value(json!({"work":work,"law_work":work,"run_id":"synthetic","scope":"installed_observation",
            "domain":"process_export","consumer":"synthetic","bindings":{"client_binary":"01".repeat(32),"relay_binary":"02".repeat(32),
            "client_config":"04".repeat(32),"relay_config":"05".repeat(32)},"client_sent_bytes":1,"relay_received_bytes":1,
            "relay_sent_bytes":1,"client_received_bytes":1,"directions":[{},{}]})).unwrap(),
        plan:preregistration::test_plan()};
    f.plan.document.work = work;
    f.plan.document.metrics.clear();
    let mut rng = StdRng::seed_from_u64(73);
    let mut sent: [Value; 2] = [
        json!({"draws":[],"records":[]}),
        json!({"draws":[],"records":[]}),
    ];
    for (d, trace) in sent.iter_mut().enumerate() {
        if mec {
            let s = profile.cover_stream.as_ref().unwrap();
            let codec = if let Some(m) = &s.conditional_model {
                GeneralCoverByteCodec::new_conditional(m.clone(), s.capacity + 18, s.horizon)
                    .unwrap()
            } else {
                GeneralCoverByteCodec::new(
                    FiniteDistribution::new(s.weights.clone()).unwrap(),
                    s.capacity + 18,
                    s.horizon,
                )
                .unwrap()
            };
            let mut counts = vec![vec![0u64; 2]; if conditional { 2 } else { 1 }];
            for record in 0..9 {
                let masked = vec![record as u8; s.capacity + 18];
                let tokens = codec.encode(&masked, &mut rng).unwrap();
                assert_eq!(codec.decode(&tokens).unwrap(), masked);
                let mut state = 0;
                for token in &tokens {
                    counts[state][*token] += 1;
                    if let Some(m) = &s.conditional_model {
                        state = m.next_states[state][*token];
                    }
                }
                trace["records"].as_array_mut().unwrap().push(json!({"record":record,"kind":if record==8{"end"}else{"data"},
                    "stage":"emitted","data_bytes":if record==8{0}else{1},"payload_sha256":if record==8{digest(&[])}else{digest(b"a")},
                    "tokens":tokens,"wire_tokens":s.horizon,"masked_sha256":digest(&masked)}));
            }
            for (state, row) in counts.iter().enumerate() {
                for label in ["codec", "emitted"] {
                    f.plan.document.metrics.push(metric(
                        format!("conditional_{label}/d{d}/s{state}"),
                        row.iter().sum(),
                    ));
                }
            }
        } else {
            for record in 0..2048 {
                let z = if liu { record % 2 } else { 0 };
                trace["draws"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"record":record,"read_bytes":z+1,"row":z,"action":z}));
                trace["records"].as_array_mut().unwrap().push(json!({"record":record,"kind":"data","stage":"emitted",
                    "data_bytes":z+1,"payload_sha256":digest(&vec![b'a';z+1]),"tokens":[],"wire_tokens":0,"masked_sha256":null}));
            }
            trace["records"].as_array_mut().unwrap().push(
                json!({"record":2048,"kind":"end","stage":"emitted","data_bytes":0,
                "payload_sha256":digest(&[]),"tokens":[],"wire_tokens":0,"masked_sha256":null}),
            );
            f.plan
                .document
                .metrics
                .push(metric(format!("calibration/d{d}"), 60));
            for z in 0..y {
                f.plan
                    .document
                    .metrics
                    .push(metric(format!("sampler/d{d}/r{z}"), 2048 / y as u64));
            }
            let m = metric(
                if liu {
                    format!("wasserstein/d{d}/c0")
                } else {
                    format!("cost/d{d}")
                },
                if liu { 2048 } else { 60 },
            );
            if liu {
                f.plan.document.metrics.push(m);
            }
        }
    }
    for i in 0..2 {
        let mut traces = sent.clone();
        for (d, trace) in traces.iter_mut().enumerate() {
            if d != i {
                trace["draws"] = json!([]);
                for r in trace["records"].as_array_mut().unwrap() {
                    r["stage"] = json!("authenticated");
                }
            }
        }
        f.peers[i] = json!({"schema":"aegis.privacy-peer-measurement","version":1,"work":work,"run_id":"synthetic",
            "role":if i==0{"client"}else{"relay"},"profile_sha256":profile_hash,"binary_sha256":format!("{:02x}",i+1).repeat(32),
            "config_sha256":format!("{:02x}",i+4).repeat(32),"trials":[{"id":0,"unit_sha256":runtime_unit,"outcome":"complete",
            "observed_until_ns":100,"admission":admission,"directions":traces}]});
        if liu && i == 0 {
            f.peers[i]["trials"][0]["admission"]["target_dial_ns"] = Value::Null;
        }
        if !mec {
            let mut receipts = Vec::new();
            for phase in 0..2 {
                for d in 0..2 {
                    for repeat in 0..if phase == 0 { 1 } else { 60 } {
                        receipts.push(ReadBinReceipt {
                            scope: Scope {
                                direction: if d == 0 {
                                    Direction::ClientToServer
                                } else {
                                    Direction::ServerToClient
                                },
                                class: 0,
                                purpose: Purpose::Tcp,
                                workload_sha256: workload_hash,
                            },
                            unit_sha256: sha2::Sha256::digest(
                                format!("calibration-{i}-{phase}-{d}-{repeat}").as_bytes(),
                            )
                            .into(),
                            profile_sha256: profile_sha256(&profile).unwrap(),
                            binary_sha256: [(i + 1) as u8; 32],
                            read_alphabet_version: if liu { 2 } else { 1 },
                            length_bin_upper: (1..=y as u16).collect(),
                            counts: vec![4096 / y as u64; y],
                            source_eof: true,
                            stopped: true,
                        });
                    }
                }
            }
            let evaluation = receipts.split_off(2);
            f.calibration[i] = serde_json::to_value(CalibrationArtifact {
                version: 1,
                binary_sha256: [(i + 1) as u8; 32],
                maximum_evaluation_tv_millionths: 500_000,
                training: receipts,
                evaluation,
            })
            .unwrap();
        }
    }
    f.update(true);
    f
}

#[test]
fn e3_full_synthetic_contracts_use_only_test_calculator() {
    for (work, conditional) in [
        (Work::PrivacyAgainstStatisticalInference, false),
        (Work::RateDistortionForEncryptedTraffic, false),
        (Work::MinimumEntropyCoupling, false),
        (Work::MinimumEntropyCoupling, true),
    ] {
        let f = fixture(work, conditional);
        assert!(f.result().is_ok(), "{work:?}: {:?}", f.result().err());
        let evidence = f.result().unwrap();
        assert!(acceptance::authorize(work, "synthetic", true, true, &f.plan, evidence).is_ok());
        assert!(privacy_criterion::synthetic::check_input(
            work,
            &f.bundle["reference"]["profile"],
            &f.o.directions[0]
        )
        .is_ok());
    }
}

#[test]
fn e3_forgery_overlap_population_and_preregistration_controls() {
    for mutation in 0..12 {
        let mut f = fixture(Work::PrivacyAgainstStatisticalInference, false);
        match mutation {
            0 => f.peers[0]["role"] = json!("relay"),
            1 => f.peers[0]["trials"][0]["directions"][0]["draws"][0]["secret"] = json!(0),
            2 => f.calibration[0]["evaluation"][0]["unit_sha256"] = json!(vec![3; 32]),
            3 => f.peers[1]["trials"] = json!([]),
            4 => {
                f.peers[1]["trials"][0]["directions"][0]["records"][0]["payload_sha256"] =
                    json!("ff".repeat(32))
            }
            5 => f.bundle["reference"]["laws"][0]["counts"][0] = json!(0),
            6 => f.plan.document.metrics[0].method = "histogram_0.10".into(),
            7 => f.plan.document.metrics[0].planned_samples += 1,
            8 => f.plan.document.metrics[0].effect_size = 0.00001,
            9 => f.plan.document.metrics[0].max_half_width = 0.00001,
            10 => {
                f.peers[0]["trials"][0]["directions"][0]["records"]
                    .as_array_mut()
                    .unwrap()
                    .pop();
            }
            11 => f.peers[0]["trials"][0]["observed_until_ns"] = json!(99),
            _ => unreachable!(),
        }
        f.update(true);
        assert!(f.result().is_err(), "mutation {mutation}");
    }
    let mut f = fixture(Work::PrivacyAgainstStatisticalInference, false);
    f.bundle["workload"] = json!({"changed":true});
    f.update(false);
    assert_eq!(
        f.result().err(),
        Some("privacy_frozen_reference_split_strata_or_workload_mismatch")
    );
    let bytes = std::fs::read(f._dir.path().join("peer-0.json")).unwrap();
    std::fs::write(
        f._dir.path().join("peer-0.json"),
        [bytes, b" ".to_vec()].concat(),
    )
    .unwrap();
    assert!(f.result().is_err());
}

fn refresh_profile(f: &mut Fixture) {
    let p: aegis_core::carrier_runtime::PrivacySettings =
        serde_json::from_value(f.bundle["reference"]["profile"].clone()).unwrap();
    p.validate().unwrap();
    let hash = profile_sha256(&p).unwrap();
    for i in 0..2 {
        f.peers[i]["profile_sha256"] = json!(privacy_export::hex(&hash));
        for phase in ["training", "evaluation"] {
            for r in f.calibration[i][phase].as_array_mut().unwrap() {
                r["profile_sha256"] = json!(hash.to_vec());
            }
        }
    }
}
fn add_calibration_class(f: &mut Fixture) {
    for i in 0..2 {
        for phase in ["training", "evaluation"] {
            let mut extra = f.calibration[i][phase].as_array().unwrap().clone();
            for r in &mut extra {
                r["scope"]["class"] = json!(1);
                let bytes = serde_json::to_vec(&r["unit_sha256"]).unwrap();
                r["unit_sha256"] = json!(sha2::Sha256::digest(bytes).to_vec());
            }
            f.calibration[i][phase]
                .as_array_mut()
                .unwrap()
                .extend(extra);
        }
    }
    for m in &mut f.plan.document.metrics {
        if m.metric.starts_with("calibration/")
            || m.metric.starts_with("mean_mi/")
            || m.metric.starts_with("cost/")
        {
            m.planned_samples *= 2;
        }
    }
}

#[test]
fn e3_pasi_mean_maximum_and_minimax_use_distinct_uncertainty() {
    for objective in [
        Value::Null,
        json!({"kind":"maximum_information","leakage_cap_millibits":4000,"cost_gap":1}),
        json!({"kind":"minimax_information","leakage_gap_millibits":1,"cost_gap":1,"cap_programs":1}),
    ] {
        let mut f = fixture(Work::PrivacyAgainstStatisticalInference, false);
        f.bundle["reference"]["profile"]["adaptive_channel"]["joint_counts"] = json!([[1], [1]]);
        if !objective.is_null() {
            f.bundle["reference"]["profile"]["adaptive_channel"]["objective"] = objective.clone();
        }
        for d in 0..2 {
            f.bundle["reference"]["laws"][d]["secrets"] = json!(2);
            f.bundle["reference"]["laws"][d]["input_joint"] = json!([0.5, 0.5]);
            f.bundle["reference"]["laws"][d]["exact_threshold_sampler"] =
                json!(!objective.is_null());
        }
        add_calibration_class(&mut f);
        refresh_profile(&mut f);
        for d in 0..2 {
            f.plan
                .document
                .metrics
                .push(metric(format!("mean_mi/d{d}"), 120));
        }
        for m in &mut f.plan.document.metrics {
            if m.metric.starts_with("mean_mi/") {
                if !objective.is_null() {
                    m.metric = m.metric.replace("mean_mi", "maximum_information");
                }
                m.max_half_width = 0.5;
                m.acceptance_limit = 0.5;
                m.effect_size = 1.0;
            }
        }
        f.update(true);
        let e = f.result().unwrap();
        assert!(e.precision.iter().any(|p| (p.metric.starts_with("mean_mi/")
            || p.metric.starts_with("maximum_information/"))
            && p.achieved_half_width == 0.0));
        for m in &mut f.plan.document.metrics {
            if m.metric.starts_with("mean_mi/") || m.metric.starts_with("maximum_information/") {
                m.acceptance_limit = 1e9;
            }
        }
        assert_eq!(
            f.result().err(),
            Some("privacy_trivial_preregistered_bounds")
        );
    }
}

fn two_class_liu() -> Fixture {
    let mut f = fixture(Work::RateDistortionForEncryptedTraffic, false);
    let l = &mut f.bundle["reference"]["profile"]["liu_channel"];
    l["class_weights"] = json!([1, 1]);
    l["client_to_server_counts"] = json!([[1, 1], [1, 1]]);
    l["server_to_client_counts"] = json!([[1, 1], [1, 1]]);
    l["policy_ack_class"] = json!(1);
    l["target_classes"] =
        json!([{"host":"fixture2.invalid","port":443,"transport":"tcp","class":1}]);
    for d in 0..2 {
        let law = &mut f.bundle["reference"]["laws"][d];
        law["rows"] = json!(4);
        law["secrets"] = json!(2);
        law["active_rows"] = json!(vec![true; 4]);
        law["counts"] = json!([1u64 << 53, 0, 0, 1u64 << 53, 1u64 << 53, 0, 0, 1u64 << 53]);
        law["optimization_probabilities"] = json!([1.0, 0.0, 0.0, 1.0, 1.0, 0.0, 0.0, 1.0]);
        law["input_joint"] = json!([0.25, 0.25, 0.0, 0.0, 0.0, 0.0, 0.25, 0.25]);
        law["costs"] = json!([0.0, 1.0, 1.0, 0.0, 0.0, 1.0, 1.0, 0.0]);
        law["allowed"] = json!(vec![true; 8]);
    }
    let context = json!({"purpose":"traffic","host":"fixture2.invalid","port":443,"transport":"tcp","class":1});
    let typed: aegis_core::traffic_privacy::liu_channel::BoundContext =
        serde_json::from_value(context.clone()).unwrap();
    let context_hash = digest(&serde_json::to_vec(&typed).unwrap());
    f.bundle["trials"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":1,"unit_sha256":"06".repeat(32),"context":context}));
    f.bundle["split"]["runtime_units"]
        .as_array_mut()
        .unwrap()
        .push(json!("06".repeat(32)));
    for i in 0..2 {
        let mut t = f.peers[i]["trials"][0].clone();
        t["id"] = json!(1);
        t["unit_sha256"] = json!("06".repeat(32));
        t["admission"] = json!({"context":context,"peer_context_sha256":context_hash,"open_ns":1,"admitted_ns":2,"target_dial_ns":if i==0 {Value::Null}else{json!(3)}});
        for d in 0..2 {
            for draw in t["directions"][d]["draws"].as_array_mut().unwrap() {
                draw["row"] = json!(draw["row"].as_u64().unwrap() + 2);
            }
        }
        f.peers[i]["trials"].as_array_mut().unwrap().push(t);
    }
    add_calibration_class(&mut f);
    refresh_profile(&mut f);
    for d in 0..2 {
        f.plan
            .document
            .metrics
            .push(metric(format!("mean_mi/d{d}"), 120));
        for r in 2..4 {
            f.plan
                .document
                .metrics
                .push(metric(format!("sampler/d{d}/r{r}"), 1024));
        }
        f.plan
            .document
            .metrics
            .push(metric(format!("wasserstein/d{d}/c1"), 2048));
    }
    for m in &mut f.plan.document.metrics {
        if m.metric.starts_with("mean_mi/") {
            m.max_half_width = 0.9;
            m.acceptance_limit = 0.9;
            m.effect_size = 1.0;
        }
    }
    f.update(true);
    f
}
#[test]
fn e3_liu_requires_every_class_and_peer_target_admission() {
    let f = two_class_liu();
    // This small two-class fixture cannot establish a nontrivial MI bound.
    assert_eq!(f.result().err(), Some("privacy_precision_power_or_limit"));
    for mutation in 0..7 {
        let mut f = two_class_liu();
        match mutation {
            0 => {
                f.bundle["trials"].as_array_mut().unwrap().pop();
                f.bundle["split"]["runtime_units"]
                    .as_array_mut()
                    .unwrap()
                    .pop();
                for p in &mut f.peers {
                    p["trials"].as_array_mut().unwrap().pop();
                }
            }
            1 => f.peers[1]["trials"][0]["admission"]["target_dial_ns"] = json!(1),
            2 => f.peers[1]["trials"][0]["admission"]["context"]["host"] = json!("foreign.invalid"),
            3 => f.peers[0]["trials"][1]["admission"]["target_dial_ns"] = json!(3),
            4 => f.peers[0]["trials"][1]["directions"][0]["draws"][0]["row"] = json!(0),
            5 => {
                f.plan
                    .document
                    .metrics
                    .iter_mut()
                    .find(|m| m.metric == "wasserstein/d0/c0")
                    .unwrap()
                    .acceptance_limit = 2.0
            }
            6 => {
                f.plan
                    .document
                    .metrics
                    .iter_mut()
                    .find(|m| m.metric == "mean_mi/d0")
                    .unwrap()
                    .acceptance_limit = -1.0
            }
            _ => unreachable!(),
        }
        f.update(true);
        assert!(f.result().is_err(), "mutation {mutation}");
    }
}

fn add_mec_prefix(f: &mut Fixture, id: u64, outcome: &str, empty: bool) {
    let unit = format!("{:02x}", 64 + id).repeat(32);
    f.bundle["trials"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":id,"unit_sha256":unit,"context":null}));
    f.bundle["split"]["runtime_units"]
        .as_array_mut()
        .unwrap()
        .push(json!(unit));
    for i in 0..2 {
        let mut traces = json!([{"draws":[],"records":[]},{"draws":[],"records":[]}]);
        if !empty {
            for d in 0..2 {
                let tokens = vec![0usize; if d == i { 8 } else { 4 }];
                traces[d]["records"] = json!([{"record":0,"kind":"data","stage":"prefix","data_bytes":1,
                "payload_sha256":null,"tokens":tokens,"wire_tokens":4,"masked_sha256":null}]);
            }
        }
        f.peers[i]["trials"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":id,"unit_sha256":unit,"outcome":outcome,
            "observed_until_ns":100,"admission":null,"directions":traces}));
    }
    if !empty {
        for m in &mut f.plan.document.metrics {
            if m.metric.ends_with("/s0") {
                m.planned_samples += if m.metric.starts_with("conditional_codec") {
                    8
                } else {
                    4
                };
            }
        }
    }
}
#[test]
fn e3_mec_full_decode_end_conditional_law_and_all_failed_prefixes() {
    let mut f = fixture(Work::MinimumEntropyCoupling, true);
    add_mec_prefix(&mut f, 1, "refused", false);
    add_mec_prefix(&mut f, 2, "unfinished", true);
    f.update(true);
    let e = f.result().unwrap();
    assert_eq!(
        (
            e.population.started,
            e.population.evaluated,
            e.population.refused,
            e.population.unfinished
        ),
        (3, 3, 1, 1)
    );
    let report = privacy_criterion::synthetic::entropy_report(&f.o, &f.plan).unwrap();
    assert_eq!(report["optimality_proven"], false);
    assert!(
        report["mean_joint_entropy_bits"].as_f64().unwrap()
            >= report["mean_marginal_lower_bound_bits"].as_f64().unwrap() - 1e-10
    );
    for mutation in 0..6 {
        let mut f = fixture(Work::MinimumEntropyCoupling, true);
        match mutation {
            0 => {
                f.peers[0]["trials"][0]["directions"][0]["records"][0]["masked_sha256"] =
                    json!("ff".repeat(32))
            }
            1 => {
                f.peers[1]["trials"][0]["directions"][0]["records"][0]["tokens"]
                    .as_array_mut()
                    .unwrap()
                    .pop();
            }
            2 => {
                f.peers[0]["trials"][0]["directions"][0]["records"]
                    .as_array_mut()
                    .unwrap()
                    .pop();
            }
            3 => {
                f.peers[1]["trials"][0]["directions"][0]["records"][0]["payload_sha256"] =
                    json!(digest(b"wrong"))
            }
            4 => {
                f.peers[0]["trials"][0]["directions"][0]["records"][0]["tokens"] =
                    json!(vec![0; 256])
            }
            5 => f.plan.document.metrics[0].max_half_width = 0.00001,
            _ => unreachable!(),
        }
        f.update(true);
        assert!(f.result().is_err(), "mutation {mutation}");
    }
}

#[test]
fn e3_signed_operator_json_cannot_replace_native_peer_export() {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    for work in [
        Work::PrivacyAgainstStatisticalInference,
        Work::RateDistortionForEncryptedTraffic,
        Work::MinimumEntropyCoupling,
    ] {
        let mut f = fixture(work, false);
        f.o.consumer = work.consumer().into();
        let mut case = Case {
            work,
            run_id: "synthetic".into(),
            inputs: BTreeMap::new(),
            custody: None,
            preregistration: None,
        };
        for (i, role) in ["client", "relay"].iter().enumerate() {
            let binary = f.artifact(&format!("{role}.bin"), &json!({"synthetic_binary":role}));
            let binary: Artifact = decode(&binary).unwrap();
            let binary_bytes: Vec<u8> = (0..32)
                .map(|n| u8::from_str_radix(&binary.sha256[n * 2..n * 2 + 2], 16).unwrap())
                .collect();
            f.o.bindings
                .insert(format!("{role}_binary"), binary.sha256.clone());
            f.peers[i]["binary_sha256"] = json!(binary.sha256);
            if !f.calibration[i].is_null() {
                f.calibration[i]["binary_sha256"] = json!(binary_bytes);
                for phase in ["training", "evaluation"] {
                    for r in f.calibration[i][phase].as_array_mut().unwrap() {
                        r["binary_sha256"] = json!(binary_bytes);
                    }
                }
            }
            case.inputs.insert(format!("{role}_binary"), binary);
            let config = if i == 0 {
                json!({"relay":{"authenticated_shaping":f.bundle["reference"]["profile"]}})
            } else {
                json!({"transport":{"authenticated_shaping":f.bundle["reference"]["profile"]}})
            };
            let bytes = toml::to_string(&config).unwrap().into_bytes();
            let path = f._dir.path().join(format!("{role}.toml"));
            std::fs::write(&path, &bytes).unwrap();
            let a = Artifact {
                path,
                sha256: digest(&bytes),
            };
            f.o.bindings
                .insert(format!("{role}_config"), a.sha256.clone());
            f.peers[i]["config_sha256"] = json!(a.sha256);
            case.inputs.insert(format!("{role}_config"), a);
        }
        f.update(true);
        case.preregistration = Some(
            decode(&f.artifact(
                "plan.json",
                &serde_json::to_value(&f.plan.document).unwrap(),
            ))
            .unwrap(),
        );
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let trust = custody::Trust::parse(
            &privacy_export::hex(key.public_key().as_ref()),
            &"c".repeat(40),
        )
        .unwrap();
        let mut bytes = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        for n in [0u32, 0, 65535, 147, 2, 0, 1, 1] {
            bytes.extend(n.to_le_bytes());
        }
        bytes.push(0);
        let pcap_path = f._dir.path().join("synthetic.pcap");
        std::fs::write(&pcap_path, &bytes).unwrap();
        let pcap = json!({"path":pcap_path,"sha256":digest(&bytes)});
        let mut processes = Vec::new();
        let mut captures = Vec::new();
        for role in ["client", "relay"] {
            let package = f.artifact(&format!("{role}.deb"), &json!({"synthetic_package":role}));
            processes.push(json!({"role":role,"host_id_sha256":"d".repeat(64),"boot_id_sha256":"e".repeat(64),"pid":10,
                "process_start_ticks":20,"observed_from_unix_ns":1,"observed_until_unix_ns":4_000_000_000u64,
                "executable_sha256":case.inputs[&format!("{role}_binary")].sha256,"config_sha256":case.inputs[&format!("{role}_config")].sha256,
                "package":package,"installed_package_sha256":package["sha256"]}));
            captures.push(json!({"role":role,"host_id_sha256":"d".repeat(64),"boot_id_sha256":"e".repeat(64),"pid":10,
                "process_start_ticks":20,"started_unix_ns":100,"ended_unix_ns":4_000_000_000u64,"dropped_packets":0,"packets":1,"file":pcap}));
        }
        for (name, doc) in [
            (
                "inventory",
                json!({"schema":"aegis.installed-inventory","version":1,"work":work,"run_id":"synthetic","commit":trust.commit,"peers":processes}),
            ),
            (
                "capture",
                json!({"schema":"aegis.installed-capture","version":1,"work":work,"run_id":"synthetic","peers":captures}),
            ),
        ] {
            let a: Artifact = decode(&f.artifact(name, &doc)).unwrap();
            f.o.bindings.insert(name.into(), a.sha256.clone());
            case.inputs.insert(name.into(), a);
        }
        let mut document = json!({"schema":"aegis.installed-custody","version":1,"work":work,"run_id":"synthetic","commit":trust.commit,
            "started_unix_ns":1_000_000_000u64,"ended_unix_ns":3_000_000_000u64,"registered_unix_ns":1,
            "preregistration_sha256":case.preregistration.as_ref().unwrap().sha256,"bindings":f.o.bindings,
            "direction_sha256":f.o.directions.iter().map(|d|digest(&serde_json::to_vec(d).unwrap())).collect::<Vec<_>>(),
            "process_export_sha256":null,"application_bytes":[f.o.client_sent_bytes,f.o.relay_received_bytes,f.o.relay_sent_bytes,f.o.client_received_bytes],"complete_interval":true,"population":[{"id":0,"outcome":"complete"}]});
        let seal = |case: &mut Case, doc: &Value, key: &Ed25519KeyPair| {
            let bytes = serde_json::to_vec(doc).unwrap();
            let artifact = f.artifact("custody-document.json", doc);
            case.custody = Some(
                decode(&f.artifact(
                    "custody-seal.json",
                    &json!({"version":1,"document":artifact,
                "signature_ed25519":privacy_export::hex(key.sign(&bytes).as_ref())}),
                ))
                .unwrap(),
            );
        };
        seal(&mut case, &document, &key);
        let receipt = assess_with_trust(&case, Some(&f.o), Some(&trust));
        assert!(
            !receipt.pass,
            "{work:?}: {} / {}",
            receipt.reason, receipt.acceptance_reason
        );
        assert_eq!(receipt.reason, "client_export_missing");
        assert!(receipt.coupling_entropy_report.is_none());
        let impostor = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        seal(&mut case, &document, &impostor);
        assert!(!assess_with_trust(&case, Some(&f.o), Some(&trust)).pass);
        document["population"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":9,"outcome":"unfinished"}));
        seal(&mut case, &document, &key);
        let receipt = assess_with_trust(&case, Some(&f.o), Some(&trust));
        assert!(!receipt.pass);
    }
}

#[test]
fn e3_more_correlated_reads_do_not_create_independent_calibration_units() {
    let mut f = fixture(Work::PrivacyAgainstStatisticalInference, false);
    let before = f.result().unwrap();
    for a in &mut f.calibration {
        for phase in ["training", "evaluation"] {
            for r in a[phase].as_array_mut().unwrap() {
                for n in r["counts"].as_array_mut().unwrap() {
                    *n = json!(n.as_u64().unwrap() * 100);
                }
            }
        }
    }
    f.update(true);
    let after = f.result().unwrap();
    for (a, b) in before.precision.iter().zip(&after.precision) {
        assert_eq!(a.samples, b.samples);
        assert_eq!(a.achieved_half_width, b.achieved_half_width);
    }
    f.o.relay_received_bytes += 1;
    assert_eq!(
        f.result().err(),
        Some("privacy_independent_application_byte_mismatch")
    );
}
