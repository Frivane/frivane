use super::*;
use aegis_core::{
    brain::recent_routes::paper_bandit::PaperAlgorithm,
    routing_export::{SCHEMA, VERSION},
};
use ring::signature::{Ed25519KeyPair, KeyPair};

#[test]
fn common_core_dispatches_distinct_observed_topology_criteria_without_full_pass() {
    use super::super::super::{
        acceptance, custody, preregistration, work_custody, Artifact, Work as GateWork,
    };
    for (raw_work, gate_work) in [
        (
            Work::ErrorAndAttackTolerance,
            GateWork::ErrorAndAttackTolerance,
        ),
        (Work::CatastrophicCascade, GateWork::CatastrophicCascade),
    ] {
        let mut f = fixture(raw_work);
        let (process, evidence) = f.seal();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("observed-topology.json");
        std::fs::write(&path, &evidence).unwrap();
        let artifact = Artifact {
            path,
            sha256: hash(&evidence),
        };
        let client =
            serde_json::json!({"relay":{"endpoint_bandit":{"dependency_policy":f.policy}}});
        let inputs = match gate_work {
            GateWork::ErrorAndAttackTolerance => work_custody::Inputs::ErrorAndAttackTolerance {
                contract: f.contract,
                evidence: artifact,
            },
            _ => work_custody::Inputs::CatastrophicCascade {
                contract: f.contract,
                evidence: artifact,
            },
        };
        let custody = custody::VerifiedCustody {
            sha256: "a".repeat(64),
            plan: preregistration::test_plan(),
            population: acceptance::Population {
                trials: Default::default(),
                started: 0,
                completed: 0,
                refused: 0,
                unfinished: 0,
                evaluated: 0,
            },
            work_evidence: Some(inputs),
        };
        assert_eq!(
            work_custody::topology(gate_work, &client, &process, &custody),
            Err("topology_frozen_fault_design_population_outcomes_and_precision_missing")
        );
        let foreign = if gate_work == GateWork::ErrorAndAttackTolerance {
            GateWork::CatastrophicCascade
        } else {
            GateWork::ErrorAndAttackTolerance
        };
        assert_eq!(
            work_custody::topology(foreign, &client, &process, &custody),
            Err("work_custody_binding")
        );
        std::fs::write(dir.path().join("observed-topology.json"), b"{}").unwrap();
        assert_eq!(
            work_custody::topology(gate_work, &client, &process, &custody),
            Err("input_hash_mismatch")
        );
    }
}

#[test]
fn topology_observer_missing_evidence_refuses() {
    assert_eq!(parse_evidence(b"{}"), Err("topology_observer_schema"));
}

struct Fixture {
    contract: Contract,
    policy: LiveDependencyPolicy,
    evidence: Evidence,
    records: Vec<Record>,
    operator: Ed25519KeyPair,
    observer: Ed25519KeyPair,
}

impl Fixture {
    fn seal(&mut self) -> (Vec<u8>, Vec<u8>) {
        let mut routing = Vec::new();
        for (sequence, record) in self.records.iter_mut().enumerate() {
            record.sequence = sequence as u64;
            routing.extend(serde_json::to_vec(record).unwrap());
            routing.push(b'\n');
        }
        self.evidence.snapshot.signature = self
            .operator
            .sign(&signing_message(SNAPSHOT_DOMAIN, &self.evidence.snapshot.body).unwrap())
            .as_ref()
            .to_vec();
        self.evidence.observation.body.snapshot_sha256 =
            hash(&serde_json::to_vec(&self.evidence.snapshot).unwrap());
        self.evidence.observation.body.routing_sha256 = hash(&routing);
        self.evidence.observation.signature = self
            .observer
            .sign(&signing_message(OBSERVER_DOMAIN, &self.evidence.observation.body).unwrap())
            .as_ref()
            .to_vec();
        (routing, serde_json::to_vec(&self.evidence).unwrap())
    }

    fn check(&mut self) -> Check<CheckedObservation> {
        let (routing, evidence) = self.seal();
        check(&self.contract, &self.policy, &routing, &evidence)
    }
}

fn unit(node: u32) -> String {
    hash(format!("synthetic-service-{node}").as_bytes())
}

// Synthetic observer fixture, NOT a collector or installed evidence. The path
// graph has analytically known distances; runtime stages come from the actual
// live implementation, not the independent checker under test.
fn measured_layer(graph: &GraphInput, failed: &[u32]) -> LayerObservation {
    LayerObservation {
        nodes: graph
            .nodes
            .iter()
            .map(|&node| NodeProbe {
                node,
                main_pid: if failed.contains(&node) {
                    0
                } else {
                    node + 100
                },
                service_active: !failed.contains(&node),
                listener_present: !failed.contains(&node),
            })
            .collect(),
        edges: graph
            .edges
            .iter()
            .map(|&nodes| EdgeProbe {
                nodes,
                reachable: Some(!nodes.iter().any(|n| failed.contains(n))),
            })
            .collect(),
        distances: graph
            .nodes
            .iter()
            .flat_map(|&from| {
                graph
                    .nodes
                    .iter()
                    .filter(move |&&to| to != from)
                    .map(move |&to| {
                        let low = from.min(to);
                        let high = from.max(to);
                        let reachable = !failed.iter().any(|&n| (low..=high).contains(&n));
                        DistanceProbe {
                            from,
                            to,
                            completed: true,
                            hops: reachable.then_some(high - low),
                        }
                    })
            })
            .collect(),
    }
}

fn measured_frame(
    policy: &LiveDependencyPolicy,
    spec: &TrialSpec,
    base: u64,
    outage: bool,
) -> Frame {
    let failed_a = if outage {
        spec.failed_a.as_slice()
    } else {
        &[]
    };
    let failed_b = if outage {
        spec.failed_b.as_slice()
    } else {
        &[]
    };
    Frame {
        begin_ns: base,
        end_ns: base + 100,
        endpoints: policy
            .endpoint_nodes
            .iter()
            .enumerate()
            .map(|(endpoint, node)| {
                let alive = !failed_a.contains(node);
                EndpointProbe {
                    endpoint,
                    outcome: if alive {
                        ProbeOutcome::Replied
                    } else {
                        ProbeOutcome::Refused
                    },
                    outbound_bytes: u64::from(alive),
                    inbound_bytes: u64::from(alive),
                    listener_present: alive,
                }
            })
            .collect(),
        layers: [
            measured_layer(&policy.a, failed_a),
            measured_layer(&policy.b, failed_b),
        ],
    }
}

fn record(
    records: &mut Vec<Record>,
    work: Work,
    context: u64,
    time: u64,
    observation: RoutingEvent,
) {
    records.push(Record {
        schema: SCHEMA.into(),
        version: VERSION,
        work,
        sequence: records.len() as u64,
        monotonic_ns: time,
        context,
        observation,
    });
}

fn decision(
    records: &mut Vec<Record>,
    policy: &LiveDependencyPolicy,
    work: Work,
    context: u64,
    time: u64,
    phase: Phase,
    eligible: Vec<usize>,
) {
    let trace = policy
        .prepare(policy.endpoint_nodes.len())
        .unwrap()
        .trace(&eligible)
        .unwrap();
    let digest = aegis_core::research_topology::canonical_graph_digest(policy).unwrap();
    record(
        records,
        work,
        context,
        time,
        RoutingEvent::Connectivity {
            phase,
            graph_sha256: digest.0.iter().map(|b| format!("{b:02x}")).collect(),
            attested: true,
            eligible,
            admitted: trace.admitted,
            anchors: trace.anchors,
            stages: trace.stages,
        },
    );
}

#[allow(clippy::too_many_arguments)] // Fixture mirrors the explicit event fields.
fn attempt(
    records: &mut Vec<Record>,
    dials: &mut Vec<Dial>,
    work: Work,
    context: u64,
    time: u64,
    endpoint: usize,
    attempt: u64,
    replied: bool,
) {
    record(
        records,
        work,
        context,
        time,
        RoutingEvent::Attempt { endpoint, attempt },
    );
    record(
        records,
        work,
        context,
        time + 10,
        RoutingEvent::Outcome {
            endpoint,
            attempt,
            round: attempt,
            outbound: replied,
            inbound: replied,
            reward: replied.then_some(1),
            evidence: if replied { 3 } else { 0 },
        },
    );
    dials.push(Dial {
        context,
        attempt,
        endpoint,
        begin_ns: time + 2,
        end_ns: time + 8,
        outcome: if replied {
            ProbeOutcome::Replied
        } else {
            ProbeOutcome::Refused
        },
        outbound_bytes: u64::from(replied),
        inbound_bytes: u64::from(replied),
    });
}

fn fixture(work: Work) -> Fixture {
    let policy = LiveDependencyPolicy {
        a: GraphInput {
            nodes: vec![0, 1, 2, 3],
            edges: vec![[0, 1], [1, 2], [2, 3]],
        },
        b: GraphInput {
            nodes: vec![10, 11, 12, 13],
            edges: vec![[10, 11], [11, 12], [12, 13]],
        },
        dependency_pairs: vec![[0, 12], [1, 11], [2, 10], [3, 13]],
        endpoint_nodes: vec![0, 1, 2, 3],
        anchor_a: 0,
        anchor_b: 12,
        unavailable_a: vec![],
        unavailable_b: vec![],
    };
    let lab = LabTopology {
        members_a: policy
            .a
            .nodes
            .iter()
            .map(|&node| Member {
                node,
                unit_sha256: unit(node),
            })
            .collect(),
        members_b: policy
            .b
            .nodes
            .iter()
            .map(|&node| Member {
                node,
                unit_sha256: unit(node),
            })
            .collect(),
        endpoint_unit_sha256: policy.endpoint_nodes.iter().map(|&n| unit(n)).collect(),
        shared_target: "aegis-lab-synthetic.target".into(),
        shared_members_sha256: {
            let mut v = vec![unit(1), unit(11)];
            v.sort();
            v
        },
    };
    let kinds = if work == Work::CatastrophicCascade {
        vec![
            FaultKind::SingleNode,
            FaultKind::Anchor,
            FaultKind::Correlated,
        ]
    } else {
        vec![FaultKind::SingleNode, FaultKind::Anchor]
    };
    let specs: Vec<_> = kinds
        .into_iter()
        .enumerate()
        .map(|(id, kind)| TrialSpec {
            id: id as u64,
            kind,
            failed_a: vec![if kind == FaultKind::Anchor { 0 } else { 1 }],
            failed_b: if kind == FaultKind::Correlated {
                vec![11]
            } else {
                vec![]
            },
            control_endpoint: 3,
            begin_ns: 1000 * (id as u64 + 1),
            end_ns: 1000 * (id as u64 + 1) + 600,
        })
        .collect();
    let operator = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
    let observer = Ed25519KeyPair::from_seed_unchecked(&[2; 32]).unwrap();
    let contract = Contract {
        operator_key: operator.public_key().as_ref().try_into().unwrap(),
        observer_key: observer.public_key().as_ref().try_into().unwrap(),
        run_id: "synthetic-not-installed".into(),
        work,
        preregistration_sha256: hash(b"frozen-synthetic-plan"),
        private_mapping_sha256: hash(b"private-synthetic-mapping"),
        capture_sha256: hash(b"synthetic-capture"),
        inventory_sha256: hash(b"synthetic-inventory"),
        capture_begin_unix: 120,
        capture_end_unix: 140,
        now_unix: 150,
        maximum_snapshot_age_secs: 100,
        minimum_snapshot_serial: 7,
        maximum_clock_error_ns: 1,
        trials: specs.clone(),
    };
    let mut records = Vec::new();
    let mut dials = Vec::new();
    let trials = specs
        .into_iter()
        .map(|spec| {
            let base = spec.begin_ns;
            let context = spec.id + 1;
            record(
                &mut records,
                work,
                context,
                base + 1,
                RoutingEvent::Context {
                    algorithm: PaperAlgorithm::SlidingWindow {
                        rounds: 16,
                        xi: 1.0,
                    },
                    pool: vec![0, 1, 2, 3],
                    starting_round: 0,
                },
            );
            decision(
                &mut records,
                &policy,
                work,
                context,
                base + 30,
                Phase::PreRank,
                vec![0, 1, 2, 3],
            );
            decision(
                &mut records,
                &policy,
                work,
                context,
                base + 40,
                Phase::PreAttempt,
                vec![0, 1, 2, 3],
            );
            attempt(
                &mut records,
                &mut dials,
                work,
                context,
                base + 50,
                3,
                0,
                true,
            );
            // A genuine refused attempt precedes the stable post-cooldown window.
            decision(
                &mut records,
                &policy,
                work,
                context,
                base + 130,
                Phase::PreRank,
                vec![0, 1, 2, 3],
            );
            decision(
                &mut records,
                &policy,
                work,
                context,
                base + 140,
                Phase::PreAttempt,
                vec![0, 1, 2, 3],
            );
            attempt(
                &mut records,
                &mut dials,
                work,
                context,
                base + 150,
                spec.failed_a[0] as usize,
                1,
                false,
            );
            let eligible: Vec<_> = (0..4)
                .filter(|id| !spec.failed_a.contains(&(*id as u32)))
                .collect();
            decision(
                &mut records,
                &policy,
                work,
                context,
                base + 220,
                Phase::PreRank,
                eligible,
            );
            decision(
                &mut records,
                &policy,
                work,
                context,
                base + 420,
                Phase::PreRank,
                vec![0, 1, 2, 3],
            );
            decision(
                &mut records,
                &policy,
                work,
                context,
                base + 430,
                Phase::PreAttempt,
                vec![0, 1, 2, 3],
            );
            attempt(
                &mut records,
                &mut dials,
                work,
                context,
                base + 440,
                3,
                2,
                true,
            );
            let unit_sha256 = if spec.kind == FaultKind::Correlated {
                hash(lab.shared_target.as_bytes())
            } else {
                unit(spec.failed_a[0])
            };
            Trial {
                before: measured_frame(&policy, &spec, base + 10, false),
                outage: measured_frame(&policy, &spec, base + 200, true),
                recovered: measured_frame(&policy, &spec, base + 400, false),
                stop: Action {
                    requested_ns: base + 115,
                    completed_ns: base + 120,
                    succeeded: true,
                    unit_sha256: unit_sha256.clone(),
                    systemd_evidence_sha256: hash(b"synthetic-stop"),
                },
                start: Action {
                    requested_ns: base + 310,
                    completed_ns: base + 320,
                    succeeded: true,
                    unit_sha256,
                    systemd_evidence_sha256: hash(b"synthetic-start"),
                },
                membership: std::array::from_fn(|_| affected(&spec, &lab)),
                spec,
            }
        })
        .collect();
    let graph = aegis_core::research_topology::canonical_graph_digest(&policy).unwrap();
    let evidence = Evidence {
        snapshot: Signed {
            signature: vec![],
            body: Snapshot {
                version: 1,
                serial: 7,
                run_id: contract.run_id.clone(),
                work,
                preregistration_sha256: contract.preregistration_sha256.clone(),
                private_mapping_sha256: contract.private_mapping_sha256.clone(),
                graph_sha256: graph.0.iter().map(|b| format!("{b:02x}")).collect(),
                issued_unix: 100,
                expires_unix: 200,
                topology: lab,
            },
        },
        observation: Signed {
            signature: vec![],
            body: Observation {
                version: 1,
                run_id: contract.run_id.clone(),
                work,
                preregistration_sha256: contract.preregistration_sha256.clone(),
                snapshot_sha256: String::new(),
                routing_sha256: String::new(),
                capture_sha256: contract.capture_sha256.clone(),
                inventory_sha256: contract.inventory_sha256.clone(),
                clock: ClockMap {
                    routing_origin_ns: 0,
                    observer_origin_ns: 0,
                    error_ns: 0,
                },
                capture_begin_ns: 0,
                capture_end_ns: 4000,
                listener_population_complete: true,
                trials,
                dials,
            },
        },
    };
    Fixture {
        contract,
        policy,
        evidence,
        records,
        operator,
        observer,
    }
}

#[test]
fn synthetic_attack_and_distinct_nontrivial_cascade_check_metrics_and_recovery() {
    for work in [Work::ErrorAndAttackTolerance, Work::CatastrophicCascade] {
        let mut f = fixture(work);
        let checked = f.check().unwrap();
        assert_eq!(
            checked.trials,
            if work == Work::CatastrophicCascade {
                3
            } else {
                2
            }
        );
        assert_eq!(checked.dials, checked.trials * 3);
        assert_eq!(checked.metrics[0][0].reachable_ordered_pairs, 12);
        assert_eq!(checked.metrics[0][0].distance_sum, 20);
        assert!(
            (checked.metrics[0][0].efficiency_original_denominator - 13.0 / 18.0).abs() < 1e-12
        );
        assert_eq!(checked.metrics[1][0].component_sizes, vec![2, 1]);
        assert_eq!(checked.metrics[1][0].largest_component, vec![2, 3]);
        assert_eq!(checked.metrics[1][0].reachable_ordered_pairs, 2);
        assert!((checked.metrics[1][0].efficiency_original_denominator - 1.0 / 6.0).abs() < 1e-12);
        assert_eq!(checked.metrics[2][0].reachable_ordered_pairs, 12);
        let report = serde_json::to_value(checked).unwrap();
        assert!(report.get("pass").is_none());
        assert!(!report.to_string().contains("unit_sha256"));
    }
}

#[test]
fn forged_signature_and_untrusted_observer_are_not_custody() {
    let mut f = fixture(Work::ErrorAndAttackTolerance);
    let (routing, evidence) = f.seal();
    let mut changed: Evidence = serde_json::from_slice(&evidence).unwrap();
    changed.snapshot.body.serial += 1;
    assert_eq!(
        check(
            &f.contract,
            &f.policy,
            &routing,
            &serde_json::to_vec(&changed).unwrap()
        )
        .err(),
        Some("topology_observer_signature")
    );
    f.contract.observer_key = [0; 32];
    assert_eq!(
        check(&f.contract, &f.policy, &routing, &evidence).err(),
        Some("topology_observer_signature")
    );
}

#[test]
fn signed_but_incomplete_or_false_observations_refuse() {
    for mutation in 0..24 {
        let mut f = fixture(Work::CatastrophicCascade);
        let observed = &mut f.evidence.observation.body;
        let reason = match mutation {
            0 => {
                observed.preregistration_sha256 = hash(b"posthoc-plan");
                "topology_custody_or_preregistration_binding"
            }
            1 => {
                observed.trials.pop();
                "topology_trial_population"
            }
            2 => {
                observed.trials[0].before.endpoints.pop();
                "topology_endpoint_population"
            }
            3 => {
                observed.trials[0].before.endpoints[0].outcome = ProbeOutcome::Unfinished;
                "topology_unfinished_endpoint_probe"
            }
            4 => {
                observed.trials[0].before.layers[0].edges[0].reachable = Some(false);
                "topology_realized_edge_mismatch"
            }
            5 => {
                observed.trials[0].before.layers[0].distances[0].hops = Some(9);
                "topology_measured_distance_mismatch"
            }
            6 => {
                observed.trials[0].before.layers[0].distances.pop();
                "topology_distance_population"
            }
            7 => {
                observed.trials[0].outage.endpoints[3].outcome = ProbeOutcome::Refused;
                "topology_reachability_mismatch"
            }
            8 => {
                observed.trials[2].membership[1].pop();
                "topology_action_order_or_membership"
            }
            9 => {
                observed.trials[2].stop.unit_sha256 = unit(1);
                "topology_action_custody"
            }
            10 => {
                observed.trials[0].stop.completed_ns = observed.trials[0].outage.begin_ns;
                "topology_action_order_or_membership"
            }
            11 => {
                observed.dials.pop();
                "topology_missing_listener_dial"
            }
            12 => {
                observed.dials[0].outcome = ProbeOutcome::Unfinished;
                "topology_unfinished_dial"
            }
            13 => {
                let mut extra = observed.dials[0].clone();
                extra.attempt = 99;
                observed.dials.push(extra);
                "topology_incomplete_attempt_population"
            }
            14 => {
                observed.listener_population_complete = false;
                "topology_listener_or_clock_custody"
            }
            15 => {
                observed.clock.error_ns = 2;
                "topology_listener_or_clock_custody"
            }
            16 => {
                observed.trials[0].before.layers[0].nodes[0].listener_present = false;
                "topology_service_listener_mismatch"
            }
            17 => {
                observed.trials[0].before.layers[0].distances[0].completed = false;
                "topology_unfinished_distance_probe"
            }
            18 => {
                observed.trials[0].before.layers[0].edges[0].reachable = None;
                "topology_unfinished_edge_probe"
            }
            19 => {
                observed.trials[0].before.layers[0].edges.pop();
                "topology_edge_population"
            }
            20 => {
                f.evidence.snapshot.body.serial = 6;
                "topology_stale_or_replayed_snapshot"
            }
            21 => {
                f.evidence.snapshot.body.expires_unix = 130;
                "topology_stale_or_replayed_snapshot"
            }
            22 => {
                f.evidence.snapshot.body.private_mapping_sha256 = hash(b"wrong-map");
                "topology_custody_or_preregistration_binding"
            }
            _ => {
                f.evidence.snapshot.body.topology.shared_target = "production.target".into();
                "topology_lab_mapping"
            }
        };
        assert_eq!(f.check().err(), Some(reason), "mutation {mutation}");
    }
}

#[test]
fn independently_replayed_stages_population_and_physical_admission_refuse_forgery() {
    for mutation in 0..7 {
        let mut f = fixture(Work::CatastrophicCascade);
        let reason = match mutation {
            0 => {
                let row = f
                    .records
                    .iter_mut()
                    .find(|r| matches!(r.observation, RoutingEvent::Connectivity { .. }))
                    .unwrap();
                if let RoutingEvent::Connectivity { stages, .. } = &mut row.observation {
                    stages[0].surviving_a.clear();
                }
                "topology_independent_stage_or_anchor_law"
            }
            1 => {
                let row = f
                    .records
                    .iter_mut()
                    .find(|r| r.monotonic_ns == 1220)
                    .unwrap();
                let trace = f.policy.prepare(4).unwrap().trace(&[0, 1, 2, 3]).unwrap();
                if let RoutingEvent::Connectivity {
                    eligible,
                    admitted,
                    stages,
                    anchors,
                    ..
                } = &mut row.observation
                {
                    *eligible = vec![0, 1, 2, 3];
                    *admitted = trace.admitted;
                    *stages = trace.stages;
                    *anchors = trace.anchors;
                }
                "topology_observed_failure_admission_mismatch"
            }
            2 => {
                let row = f
                    .records
                    .iter_mut()
                    .find(|r| matches!(r.observation, RoutingEvent::Connectivity { .. }))
                    .unwrap();
                if let RoutingEvent::Connectivity { attested, .. } = &mut row.observation {
                    *attested = false;
                }
                "topology_unattested_decision"
            }
            3 => {
                f.records
                    .retain(|r| !matches!(r.observation, RoutingEvent::Outcome { attempt: 1, .. }));
                "topology_incomplete_attempt_population"
            }
            4 => {
                f.records.retain(|r| r.monotonic_ns != 1220);
                "topology_missing_frame_decisions"
            }
            5 => {
                let row = f
                    .records
                    .iter_mut()
                    .find(|r| matches!(r.observation, RoutingEvent::Attempt { .. }))
                    .unwrap();
                if let RoutingEvent::Attempt { endpoint, .. } = &mut row.observation {
                    *endpoint = 99;
                }
                "topology_excluded_or_anchor_loss_dial"
            }
            _ => {
                f.contract.preregistration_sha256 = hash(b"different-trusted-plan");
                "topology_custody_or_preregistration_binding"
            }
        };
        assert_eq!(f.check().err(), Some(reason), "mutation {mutation}");
    }
}

#[test]
fn strict_schema_work_separation_and_nontrivial_bijection() {
    let mut f = fixture(Work::ErrorAndAttackTolerance);
    let (routing, evidence) = f.seal();
    let mut value: serde_json::Value = serde_json::from_slice(&evidence).unwrap();
    value["observation"]["body"]["payload"] = "not permitted".into();
    assert_eq!(
        parse_evidence(&serde_json::to_vec(&value).unwrap()).err(),
        Some("topology_observer_schema")
    );
    assert_eq!(
        super::super::check_observed(&f.contract, &f.policy, &routing, &evidence).err(),
        Some("topology_foreign_work")
    );
    let mut f = fixture(Work::CatastrophicCascade);
    f.policy.dependency_pairs[0] = f.policy.dependency_pairs[1];
    assert_eq!(f.check().err(), Some("topology_graph_policy"));
}

#[test]
fn independent_fixed_point_matches_live_all_eligibility_subsets_and_graph_ties() {
    let f = fixture(Work::CatastrophicCascade);
    for reverse in [false, true] {
        for mask in 0..16 {
            let mut eligible: Vec<_> = (0..4).filter(|id| mask & (1 << id) != 0).collect();
            if reverse {
                eligible.reverse();
            }
            let expected = f.policy.prepare(4).unwrap().trace(&eligible).unwrap();
            let checked = reference(&f.policy, &eligible).unwrap();
            assert_eq!(
                checked,
                (expected.admitted, expected.anchors, expected.stages)
            );
        }
    }
    assert_eq!(
        components(&BTreeSet::from([0, 1, 2, 3]), &[[0, 1], [2, 3]])[0],
        vec![0, 1]
    );
}

#[test]
fn independent_observed_metrics_match_reference_for_every_removal_subset() {
    let f = fixture(Work::CatastrophicCascade);
    for input in [&f.policy.a, &f.policy.b] {
        let graph = aegis_core::research_topology::Graph::new(input.clone()).unwrap();
        for mask in 0..16 {
            let failed: Vec<_> = input
                .nodes
                .iter()
                .enumerate()
                .filter_map(|(i, &node)| (mask & (1 << i) != 0).then_some(node))
                .collect();
            let expected = graph.measure(&failed).unwrap();
            let checked = layer(&measured_layer(input, &failed), input, &failed).unwrap();
            assert_eq!(checked.component_sizes, expected.component_sizes);
            assert_eq!(checked.largest_component, expected.largest_component);
            assert_eq!(
                checked.reachable_ordered_pairs,
                expected.reachable_ordered_pairs
            );
            assert_eq!(
                checked.mean_reachable_distance,
                expected.mean_reachable_distance
            );
            assert!(
                (checked.efficiency_original_denominator
                    - expected.global_efficiency_original_denominator)
                    .abs()
                    < 1e-12
            );
        }
    }
}

#[test]
fn anchor_loss_forbids_late_listener_dials_even_with_an_older_ticket() {
    let mut f = fixture(Work::CatastrophicCascade);
    // Move an otherwise valid failed dial into the stable anchor-loss interval.
    let dial = f
        .evidence
        .observation
        .body
        .dials
        .iter_mut()
        .find(|d| d.context == 2 && d.attempt == 1)
        .unwrap();
    dial.begin_ns = 2250;
    dial.end_ns = 2260;
    assert_eq!(
        f.check().err(),
        Some("topology_excluded_or_anchor_loss_dial")
    );
}

#[test]
fn precision_is_not_inferred_from_consistent_finite_observations() {
    let mut f = fixture(Work::ErrorAndAttackTolerance);
    let (routing, evidence) = f.seal();
    let checked = super::super::super::error_and_attack_tolerance::check_observed(
        &f.contract,
        &f.policy,
        &routing,
        &evidence,
    )
    .unwrap();
    // No 64-event floor, no 0.10 tolerance and no acceptance flag in this API.
    // These few finite records cannot grant acceptance; the core must enforce
    // its independently verified scientific precision contract separately.
    assert_eq!(checked.trials, 2);
    assert!(serde_json::to_value(checked).unwrap().get("pass").is_none());
}

#[test]
fn decision_adapter_invalidates_old_ticket_after_anchor_loss() {
    let f = fixture(Work::CatastrophicCascade);
    let work = f.contract.work;
    let client = serde_json::json!({"relay": {"endpoint_bandit": {"dependency_policy": f.policy}}});
    let mut records = Vec::new();
    record(
        &mut records,
        work,
        1,
        1,
        RoutingEvent::Context {
            algorithm: PaperAlgorithm::SlidingWindow {
                rounds: 16,
                xi: 1.0,
            },
            pool: vec![0, 1, 2, 3],
            starting_round: 0,
        },
    );
    // Satisfy the unchanged diagnostic floor; it must not mask the ticket law.
    for time in 10..74 {
        decision(
            &mut records,
            &f.policy,
            work,
            1,
            time,
            Phase::PreRank,
            vec![0, 1, 2, 3],
        );
    }
    decision(
        &mut records,
        &f.policy,
        work,
        1,
        100,
        Phase::PreAttempt,
        vec![0, 1, 2, 3],
    );
    let split = records.len();
    attempt(&mut records, &mut Vec::new(), work, 1, 120, 3, 0, true);
    let refs: Vec<_> = records.iter().collect();
    assert_eq!(super::super::check_decisions(&client, &refs), Ok(()));

    let tail = records.split_off(split);
    decision(
        &mut records,
        &f.policy,
        work,
        1,
        110,
        Phase::PreRank,
        vec![1, 2, 3],
    );
    records.extend(tail);
    let refs: Vec<_> = records.iter().collect();
    assert_eq!(
        super::super::check_decisions(&client, &refs),
        Err("graph_missing_preattempt")
    );
}

#[test]
fn omitted_preregistered_trial_is_not_a_complete_population() {
    let mut f = fixture(Work::CatastrophicCascade);
    let mut planned = f.contract.trials[2].clone();
    planned.id = 3;
    planned.begin_ns = 4000;
    planned.end_ns = 4600;
    f.contract.trials.push(planned);
    f.evidence.observation.body.capture_end_ns = 5000;
    assert_eq!(f.check().err(), Some("topology_trial_population"));
}
