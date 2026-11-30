//! Synthetic independent-clock fixture. Learner decisions come from the real
//! producer; observer rows below are a declared simulation, NOT lab custody.
use super::*;
use aegis_client::{
    endpoint_learner::{EndpointLearner, Registry},
    relay_endpoint_policy::EndpointId,
    routing_export::{within_attempt, DialObservation, RoutingExport},
};
use aegis_core::{
    brain::recent_routes::paper_bandit::PaperAlgorithm,
    routing_export::{ExportConfig, Record},
    RelayEndpointBanditSettings,
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

const MS: u64 = 1_000_000;

#[tokio::test]
async fn common_core_consumes_listener_correspondence_without_full_pass() {
    use super::super::{acceptance, custody, preregistration, work_custody, Artifact};
    let (client, process, observer, registration) = fixture(false).await;
    let dir = tempfile::tempdir().unwrap();
    let bytes = serde_json::to_vec(&observer).unwrap();
    let path = dir.path().join("listener.json");
    std::fs::write(&path, &bytes).unwrap();
    let mut custody = custody::VerifiedCustody {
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
        work_evidence: Some(work_custody::Inputs::NonStationaryBandits {
            registration,
            listener: Artifact {
                path: path.clone(),
                sha256: digest(&bytes),
            },
        }),
    };
    assert_eq!(
        work_custody::bandits(&client, &process, &custody),
        Err("bandit_independent_listener_churn_trial_join_precision_and_native_wire_gate_missing")
    );
    let mut wrong = observer;
    wrong.attempts[0].outbound_bytes = 0;
    let bytes = serde_json::to_vec(&wrong).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    if let Some(work_custody::Inputs::NonStationaryBandits {
        registration,
        listener,
    }) = &mut custody.work_evidence
    {
        registration.listener_export_sha256 = digest(&bytes);
        listener.sha256 = digest(&bytes);
    }
    let error = work_custody::bandits(&client, &process, &custody).unwrap_err();
    assert_ne!(
        error,
        "bandit_independent_listener_churn_trial_join_precision_and_native_wire_gate_missing"
    );
    // The fixture is still synthetic; a matching hash is not independent custody.
}
fn start(i: u64) -> u64 {
    (100 + i * 100) * MS
}

async fn fixture(rotation: bool) -> (Value, Vec<u8>, ListenerExport, Registration) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("learner.jsonl");
    let policy = RelayEndpointBanditSettings {
        algorithm: PaperAlgorithm::SlidingWindow {
            rounds: 16,
            xi: 1.0,
        },
        max_profiles: 4,
        max_contexts_per_profile: 4,
        pre_auth_block_ms: 1,
        dependency_policy: None,
        topology_snapshot: None,
    };
    let mut registry = Registry::default();
    let state = registry.admit([1; 32], [2; 32], &policy).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let export = Arc::new(
        RoutingExport::open(&ExportConfig {
            path: path.clone(),
            max_bytes: 4 * 1024 * 1024,
            works: vec![Work::NonStationaryBandits],
        })
        .unwrap(),
    );
    let mut learner = EndpointLearner::from_admitted(
        state,
        vec![EndpointId(0)],
        policy.clone(),
        [1; 32],
        deadline,
        1,
    )
    .with_research_export(export.clone());
    for i in 0..68 {
        if rotation && i == 32 {
            let state = registry.admit([3; 32], [2; 32], &policy).unwrap();
            learner = EndpointLearner::from_admitted(
                state,
                vec![EndpointId(0)],
                policy.clone(),
                [3; 32],
                deadline,
                1,
            )
            .with_research_export(export.clone());
        }
        learner.rank(&[EndpointId(0)], Instant::now()).unwrap();
        let ticket = learner.begin_attempt(EndpointId(0), deadline).unwrap();
        within_attempt(&ticket, async {
            let dial = DialObservation::begin().unwrap().unwrap();
            if i < 64 {
                dial.finish(true).unwrap();
                ticket
                    .establishment_boundary(EstablishmentBoundary::InnerAuthenticated)
                    .unwrap();
                ticket
                    .establishment_boundary(EstablishmentBoundary::OpenAccepted)
                    .unwrap();
                ticket.accepted_sent();
                ticket.observed_response();
            } else if i == 66 {
                dial.finish(false).unwrap();
                ticket.pre_auth_failure();
            } else {
                drop(dial);
                if i == 64 || i == 67 {
                    ticket.observe(aegis_core::brain::AttemptEvidence::Cancelled);
                }
            }
        })
        .await;
        drop(ticket);
        if i == 66 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    // Project the actual producer output onto a deterministic synthetic clock.
    // Rewards/ranks/rounds remain untouched. Independent observations below use
    // the same predeclared simulation schedule, not parsed process rewards.
    let mut next = 0;
    let mut process = Vec::new();
    for line in std::fs::read_to_string(path).unwrap().lines() {
        let mut row: Record = serde_json::from_str(line).unwrap();
        row.monotonic_ns = match &mut row.observation {
            RoutingEvent::Context { .. } => {
                if row.context == 0 {
                    0
                } else {
                    start(next) - 2 * MS
                }
            }
            RoutingEvent::Rank { .. } => start(next) - MS,
            RoutingEvent::Attempt { attempt, .. } => {
                next = *attempt + 1;
                start(*attempt)
            }
            RoutingEvent::Dial {
                attempt,
                stage,
                remaining_ns,
                ..
            } => {
                let delta = if *stage == DialStage::Started { 10 } else { 20 } * MS;
                *remaining_ns = 80 * MS - delta;
                start(*attempt) + delta
            }
            RoutingEvent::Establishment {
                attempt,
                boundary,
                remaining_ns,
                ..
            } => {
                let delta = if *boundary == EstablishmentBoundary::InnerAuthenticated {
                    30
                } else {
                    40
                } * MS;
                *remaining_ns = 80 * MS - delta;
                start(*attempt) + delta
            }
            RoutingEvent::Outcome { attempt, .. } | RoutingEvent::Abandoned { attempt, .. } => {
                start(*attempt) + 60 * MS
            }
            _ => panic!("unexpected fixture event"),
        };
        serde_json::to_writer(&mut process, &row).unwrap();
        process.push(b'\n');
    }
    let identity = "11".repeat(32);
    let mut observer = ListenerExport {
        version: 1,
        run_sha256: "22".repeat(32),
        observer_binary_sha256: "33".repeat(32),
        process_export_sha256: digest(&process),
        clock_id_sha256: "44".repeat(32),
        capture_start_ns: 0,
        capture_end_ns: 10_000 * MS,
        states: vec![
            ListenerState {
                at_ns: 0,
                endpoint: 0,
                generation: 0,
                identity_sha256: identity.clone(),
                available: true,
            },
            ListenerState {
                at_ns: 3250 * MS,
                endpoint: 0,
                generation: 0,
                identity_sha256: identity.clone(),
                available: false,
            },
            ListenerState {
                at_ns: 3260 * MS,
                endpoint: 0,
                generation: 1,
                identity_sha256: identity.clone(),
                available: true,
            },
            ListenerState {
                at_ns: 9000 * MS,
                endpoint: 0,
                generation: 1,
                identity_sha256: identity.clone(),
                available: false,
            },
        ],
        attempts: (0..68)
            .map(|i| ObservedAttempt {
                trial: i as usize,
                context: 0,
                attempt: i,
                endpoint: 0,
                generation: if i < 32 { 0 } else { 1 },
                started_ns: start(i),
                settled_ns: start(i) + 60 * MS,
                deadline_ns: start(i) + 80 * MS,
                authenticated_ns: (i < 64).then_some(start(i) + 30 * MS),
                opened_ns: (i < 64).then_some(start(i) + 40 * MS),
                outbound_bytes: if i < 64 { 4 } else { 0 },
                inbound_bytes: if i < 64 { 4 } else { 0 },
                terminal: match i {
                    0..64 => Terminal::Progress,
                    64 => Terminal::Cancelled,
                    65 => Terminal::Abandoned,
                    66 => Terminal::PreAuthOutage,
                    _ => Terminal::Cancelled,
                },
                sockets: vec![ObservedSocket {
                    dial: i,
                    started_ns: start(i) + 10 * MS,
                    terminal_ns: start(i) + 20 * MS,
                    stage: if i < 64 {
                        DialStage::Connected
                    } else if i == 66 {
                        DialStage::Failed
                    } else {
                        DialStage::Cancelled
                    },
                    accepted_ns: (i < 64).then_some(start(i) + 20 * MS),
                }],
            })
            .collect(),
    };
    let mut registration = Registration {
        run_sha256: observer.run_sha256.clone(),
        client_binary_sha256: "55".repeat(32),
        observer_binary_sha256: observer.observer_binary_sha256.clone(),
        process_export_sha256: digest(&process),
        listener_export_sha256: digest(&serde_json::to_vec(&observer).unwrap()),
        clock_id_sha256: observer.clock_id_sha256.clone(),
        process_origin_ns: 0,
        clock_error_ns: 0,
        capture_start_ns: 0,
        capture_end_ns: observer.capture_end_ns,
        trials: 68,
        attempts: 68,
        pins: (0..2)
            .map(|generation| ListenerPin {
                endpoint: 0,
                generation,
                identity_sha256: identity.clone(),
                contexts: vec![0],
            })
            .collect(),
    };
    if rotation {
        for state in &mut observer.states[2..] {
            state.identity_sha256 = "aa".repeat(32);
        }
        for attempt in &mut observer.attempts[32..] {
            attempt.context = 1;
        }
        registration.pins[1].identity_sha256 = "aa".repeat(32);
        registration.pins[1].contexts = vec![1];
        registration.listener_export_sha256 = digest(&serde_json::to_vec(&observer).unwrap());
    }
    (
        serde_json::json!({"research":{"routing":{"path":directory.path().join("learner.jsonl"),"max_bytes":4*1024*1024,"works":["non_stationary_bandits"]}},"relay":{"endpoints":[{}],"endpoint_bandit":policy}}),
        process,
        observer,
        registration,
    )
}

#[tokio::test]
async fn listener_custody_rejects_forgery_omission_replay_and_churn_substitution() {
    let (client, process, observer, mut r) = fixture(false).await;
    let bytes = serde_json::to_vec(&observer).unwrap();
    assert_eq!(
        verify(&client, &process, &bytes, &r),
        Ok(ListenerEvidence {
            trials: 68,
            attempts: 68,
            sockets: 68,
            listener_restarts: 1,
            identity_changes: 0,
        })
    );
    for mutation in 0..17 {
        let mut changed = observer.clone();
        match mutation {
            0 => {
                changed.attempts.pop();
            }
            1 => changed.attempts.push(changed.attempts[0].clone()),
            2 => changed.attempts[1].attempt = 0,
            3 => changed.run_sha256 = "66".repeat(32),
            4 => changed.observer_binary_sha256 = r.client_binary_sha256.clone(),
            5 => changed.attempts[0].inbound_bytes = 0,
            6 => changed.attempts[0].deadline_ns = start(0) + 15 * MS,
            7 => changed.attempts[0].sockets[0].dial = 9999,
            8 => changed.attempts[32].generation = 0,
            9 => {
                changed.states.remove(2);
            }
            10 => changed.states[2].identity_sha256 = "77".repeat(32),
            11 => changed.attempts[0].sockets[0].started_ns = start(0) + 31 * MS,
            12 => changed.attempts[1].trial = 0,
            13 => changed.clock_id_sha256 = "88".repeat(32),
            14 => changed.attempts[65].terminal = Terminal::Cancelled,
            15 => changed.attempts[66].sockets[0].stage = DialStage::Connected,
            _ => changed.attempts[0].authenticated_ns = None,
        }
        let changed = serde_json::to_vec(&changed).unwrap();
        // Without re-pinning even a one-byte forgery refuses at the hash gate.
        assert_eq!(
            verify(&client, &process, &changed, &r),
            Err("bandit_listener_hash_binding")
        );
        // Re-pinning cannot bypass work-specific consistency checks either.
        r.listener_export_sha256 = digest(&changed);
        assert!(
            verify(&client, &process, &changed, &r).is_err(),
            "mutation {mutation}"
        );
        r.listener_export_sha256 = digest(&bytes);
    }
    r.process_export_sha256 = "99".repeat(32);
    assert_eq!(
        verify(&client, &process, &bytes, &r),
        Err("bandit_listener_hash_binding")
    );
}

#[tokio::test]
async fn untrusted_registration_and_stale_identity_context_refuse() {
    let (client, process, mut observer, mut r) = fixture(false).await;
    observer.states[2].identity_sha256 = "aa".repeat(32);
    observer.states[3].identity_sha256 = observer.states[2].identity_sha256.clone();
    r.pins[1].identity_sha256 = observer.states[2].identity_sha256.clone();
    let bytes = serde_json::to_vec(&observer).unwrap();
    r.listener_export_sha256 = digest(&bytes);
    assert_eq!(
        verify(&client, &process, &bytes, &r),
        Err("bandit_listener_stale_identity_context")
    );
    r.pins[1].contexts = vec![1];
    assert_eq!(
        verify(&client, &process, &bytes, &r),
        Err("bandit_listener_identity_context")
    );
    r.client_binary_sha256 = r.observer_binary_sha256.clone();
    assert_eq!(
        verify(&client, &process, &bytes, &r),
        Err("bandit_listener_registration")
    );
}

#[tokio::test]
async fn independently_bound_identity_rotation_requires_a_fresh_real_learner_context() {
    let (client, process, observer, r) = fixture(true).await;
    let evidence = verify(
        &client,
        &process,
        &serde_json::to_vec(&observer).unwrap(),
        &r,
    )
    .unwrap();
    assert_eq!(evidence.identity_changes, 1);
    assert_eq!(evidence.attempts, 68);
}

#[tokio::test]
async fn independent_cooldown_and_cross_attempt_trial_replay_are_not_estimator_replay() {
    let (mut client, process, mut observer, mut r) = fixture(false).await;
    let bytes = serde_json::to_vec(&observer).unwrap();
    client["relay"]["endpoint_bandit"]["pre_auth_block_ms"] = 100.into();
    assert_eq!(
        verify(&client, &process, &bytes, &r),
        Err("bandit_listener_rank_cooldown")
    );
    client["relay"]["endpoint_bandit"]["pre_auth_block_ms"] = 1.into();
    // Several non-authenticated attempts in one independently tracked trial
    // are allowed. Keep the full census, then move only the final attempt into
    // an already authenticated trial: no other population guard can mask it.
    for attempt in &mut observer.attempts[64..] {
        attempt.trial = 64;
    }
    r.trials = 65;
    let bytes = serde_json::to_vec(&observer).unwrap();
    r.listener_export_sha256 = digest(&bytes);
    assert!(verify(&client, &process, &bytes, &r).is_ok());
    observer.attempts[67].trial = 0;
    let bytes = serde_json::to_vec(&observer).unwrap();
    r.listener_export_sha256 = digest(&bytes);
    assert_eq!(
        verify(&client, &process, &bytes, &r),
        Err("bandit_listener_authenticated_replay")
    );
}
