//! Endpoint bandit on the held provider path: rank before dial, then one
//! authenticated PolicyAck. Certificate and identity failures do not walk
//! to another pin. Drop of an attempt records no reward (covered in the
//! shared learner). No certificate path is reopened.
use super::relay::{production_bridge, recorder, start_armed_within};
use crate::{
    app_group::CapturedAppGroupInputs,
    bound_relay_policy::BoundRelayPolicy,
    provider_session::SessionPhase,
    provider_session_body::{spawn_traced, tests::saved},
    test_fixture::ReadyTree,
    test_relay::{pool::PoolConfig, AckReply, Behavior, RelayIdentity, TestRelay},
};
use aegis_client::endpoint_learner::{
    held_profile_identity, provider_ack_context, EndpointLearner,
};
use aegis_client::relay_endpoint_policy::EndpointId;
use aegis_core::carrier_runtime::PrivacySettings;
use serde_json::json;
use std::{
    io::ErrorKind,
    net::{SocketAddr, TcpListener},
    sync::mpsc,
    time::Duration,
};

fn bandit(block_ms: u64) -> serde_json::Value {
    json!({
        "algorithm": {"algorithm": "sliding_window", "rounds": 16, "xi": 1.0},
        "max_profiles": 16,
        "max_contexts_per_profile": 16,
        "pre_auth_block_ms": block_ms
    })
}

fn relay_settings(tree: &ReadyTree) -> aegis_core::RelaySettings {
    let bundle = tree.aegis().join("bundle");
    let identity = tree.identity_dir();
    let public = [
        std::fs::read(bundle.join("bundle.json")).unwrap(),
        std::fs::read(bundle.join("outer-ca.pem")).unwrap(),
        std::fs::read(bundle.join("inner-ca.pem")).unwrap(),
        std::fs::read(bundle.join("device-ca.pem")).unwrap(),
    ];
    BoundRelayPolicy::from_snapshot(public, None, &bundle, &identity)
        .unwrap()
        .settings()
        .relay
        .clone()
}

fn learner(tree: &ReadyTree) -> EndpointLearner {
    let settings = relay_settings(tree);
    let bundle = tree.aegis().join("bundle");
    let outer = std::fs::read(bundle.join("outer-ca.pem")).unwrap();
    let inner = std::fs::read(bundle.join("inner-ca.pem")).unwrap();
    let cert = std::fs::read(tree.identity_dir().join("device.pem")).unwrap();
    let identity = held_profile_identity(&settings, &outer, &inner, &cert).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    EndpointLearner::admit(
        identity,
        provider_ack_context(),
        settings.endpoint_bandit.as_ref().unwrap(),
        &[EndpointId(0), EndpointId(1)],
        settings.endpoints.len(),
        deadline,
    )
    .unwrap()
}

fn block_primary(tree: &ReadyTree) {
    let learner = learner(tree);
    let deadline = learner.deadline();
    let ticket = learner.begin_attempt(EndpointId(0), deadline).unwrap();
    ticket.pre_auth_failure();
}

fn quiet(listener: &TcpListener) {
    match listener.accept() {
        Err(error) if error.kind() == ErrorKind::WouldBlock => {}
        other => panic!("backup pin was dialed: {other:?}"),
    }
}

/// The primary pin is in pre-auth cooldown. Rank must skip it and the held
/// provider reaches PolicyAck on the other pin, which is the only dial.
#[test]
fn provider_endpoint_bandit_reaches_authenticated_exchange() {
    let relay_listener = TestRelay::bind();
    let relay_addr = relay_listener.local_addr().unwrap();
    let spare = TcpListener::bind("127.0.0.1:0").unwrap();
    let spare_addr = spare.local_addr().unwrap();
    spare.set_nonblocking(true).unwrap();
    let tree = ReadyTree::pooled_amended(spare_addr, &[relay_addr], |profile| {
        profile["endpoint_bandit"] = bandit(60_000);
    });
    let mut config = PoolConfig {
        reply: Some(AckReply::for_tree(&tree)),
        ..PoolConfig::default()
    };
    config.ack_limit = None;
    let relay = TestRelay::spawn_streams(relay_listener, RelayIdentity::for_tree(&tree), config);
    block_primary(&tree);
    let learner = learner(&tree);
    let (trace, _steps) = recorder();
    let (mut session, _phases, _armed) =
        start_armed_within(&tree, production_bridge(), trace, Duration::from_secs(8));
    assert!(
        relay.acks() >= 1,
        "authenticated exchange did not reach the relay"
    );
    quiet(&spare);
    assert!(session.try_join(Duration::from_secs(2)));
    let state = learner.state().lock().unwrap();
    assert_eq!(state.estimator.estimate("00").trials, 1);
    assert_eq!(
        state.estimator.estimate("01").trials,
        0,
        "ACK is not a reward"
    );
}

/// The dependency policy, rather than a pre-seeded cooldown, excludes the
/// primary. This exercises NE rank/admit against actual numeric listeners.
#[test]
fn provider_endpoint_bandit_graph_admission_precedes_dial() {
    let listener = TestRelay::bind();
    let primary = TcpListener::bind("127.0.0.1:0").unwrap();
    primary.set_nonblocking(true).unwrap();
    let tree = ReadyTree::pooled_amended(
        primary.local_addr().unwrap(),
        &[listener.local_addr().unwrap()],
        |profile| {
            profile["endpoint_bandit"] = bandit(1_000);
            profile["endpoint_bandit"]["dependency_policy"] = json!({
                "a": {"nodes": [0, 1, 2], "edges": [[0, 1], [1, 2]]},
                "b": {"nodes": [0, 1, 2], "edges": [[0, 1], [1, 2]]},
                "dependency_pairs": [[0, 0], [1, 1], [2, 2]],
                "endpoint_nodes": [0, 2],
                "anchor_a": 1, "anchor_b": 1,
                "unavailable_a": [0], "unavailable_b": []
            });
        },
    );
    let config = PoolConfig {
        reply: Some(AckReply::for_tree(&tree)),
        ..PoolConfig::default()
    };
    let relay = TestRelay::spawn_streams(listener, RelayIdentity::for_tree(&tree), config);
    let (trace, _steps) = recorder();
    let (mut session, _phases, _armed) =
        start_armed_within(&tree, production_bridge(), trace, Duration::from_secs(8));
    assert!(relay.acks() >= 1);
    assert!(session.try_join(Duration::from_secs(2)));
    quiet(&primary);
}

/// A pause after admission consumes the original establishment budget. An
/// expired ticket must not reach even the first numeric pin, let alone retry.
#[test]
fn provider_endpoint_bandit_expired_ticket_never_dials() {
    let primary = TcpListener::bind("127.0.0.1:0").unwrap();
    let backup = TcpListener::bind("127.0.0.1:0").unwrap();
    primary.set_nonblocking(true).unwrap();
    backup.set_nonblocking(true).unwrap();
    let tree = ReadyTree::pooled_amended(
        primary.local_addr().unwrap(),
        &[backup.local_addr().unwrap()],
        |profile| profile["endpoint_bandit"] = bandit(1_000),
    );
    let budget = Duration::from_millis(relay_settings(&tree).connect_timeout_ms);
    let claim = CapturedAppGroupInputs::capture_test_root(tree.root()).unwrap();
    let (tx, phases) = mpsc::channel();
    let mut session = spawn_traced(
        saved(&tree),
        claim,
        move |phase| {
            let _ = tx.send(phase);
        },
        Some(std::sync::Arc::new(move |step| {
            if step == "dial" {
                std::thread::sleep(budget + Duration::from_millis(20));
            }
        })),
    )
    .unwrap();
    assert_eq!(
        phases.recv_timeout(budget + Duration::from_secs(15)).ok(),
        Some(SessionPhase::Sealed),
        "{:?}",
        session.refusal()
    );
    assert!(session.try_join(Duration::from_secs(2)));
    quiet(&primary);
    quiet(&backup);
}

fn cover_schedule() -> PrivacySettings {
    let settings: PrivacySettings = serde_json::from_value(json!({
        "payload_bytes": 1024,
        "cadence_ms": 10,
        "buffer_bytes": 4096,
        "max_wire_bytes": 8388608,
        "io_timeout_ms": 1000,
        "session_timeout_ms": 10000,
        "max_queue_delay_ms": 10000,
        "cover_stream": {
            "tokens": [[65], [66], [67]],
            "weights": [4, 2, 1],
            "capacity": 33,
            "horizon": 1024,
            "max_records": 32,
            "buffer_bytes": 1024,
            "max_wire_bytes": 32768,
            "io_timeout_ms": 1000,
            "session_timeout_ms": 10000
        }
    }))
    .unwrap();
    settings.validate().unwrap();
    settings
}

/// The CLI admits one owned schedule beside the endpoint bandit. Cover is
/// agreed after inner TLS, and the spare pin is not dialed.
#[test]
fn provider_endpoint_bandit_with_cover_reaches_authenticated_exchange() {
    let settings = cover_schedule();
    let relay_listener = TestRelay::bind();
    let relay_addr = relay_listener.local_addr().unwrap();
    let spare = TcpListener::bind("127.0.0.1:0").unwrap();
    spare.set_nonblocking(true).unwrap();
    let tree = ReadyTree::pooled_amended(relay_addr, &[spare.local_addr().unwrap()], |profile| {
        profile["endpoint_bandit"] = bandit(60_000);
        profile["authenticated_shaping"] = serde_json::to_value(&settings).unwrap();
        profile["privacy_plan"] = json!({
            "packet_modifiers": ["cover_stream"],
            "framing_budget": {
                "max_payload_bytes": 1024,
                "max_buffer_bytes": 4096,
                "max_wire_bytes_per_direction": 8388608,
                "max_session_ms": 10000,
                "max_queue_delay_ms": 200000
            }
        });
    });
    let config = PoolConfig {
        reply: Some(AckReply::for_tree(&tree)),
        shaping: Some(settings),
        ..PoolConfig::default()
    };
    let relay = TestRelay::spawn_streams(relay_listener, RelayIdentity::for_tree(&tree), config);
    let (trace, _steps) = recorder();
    let (mut session, _phases, _armed) =
        start_armed_within(&tree, production_bridge(), trace, Duration::from_secs(8));
    assert!(
        relay.acks() >= 1,
        "bandit plus cover did not reach an authenticated exchange"
    );
    quiet(&spare);
    assert!(session.try_join(Duration::from_secs(2)));
}

/// Inner identity refusal stops. The backup pin is never dialed.
#[test]
fn provider_endpoint_bandit_identity_refusal_does_not_dial_backup() {
    let listener = TestRelay::bind();
    let relay_addr: SocketAddr = listener.local_addr().unwrap();
    let spare = TcpListener::bind("127.0.0.1:0").unwrap();
    spare.set_nonblocking(true).unwrap();
    let tree = ReadyTree::pooled_amended(relay_addr, &[spare.local_addr().unwrap()], |profile| {
        profile["endpoint_bandit"] = bandit(1_000);
    });
    let _relay = TestRelay::spawn(
        listener,
        RelayIdentity::for_tree(&tree),
        Behavior::AlertInner,
    );
    let claim = CapturedAppGroupInputs::capture_test_root(tree.root()).unwrap();
    let (tx, phases) = mpsc::channel();
    let mut session = spawn_traced(
        saved(&tree),
        claim,
        move |phase| {
            let _ = tx.send(phase);
        },
        None,
    )
    .unwrap();
    let phase = phases.recv_timeout(Duration::from_secs(8)).ok();
    assert_eq!(phase, Some(SessionPhase::Sealed), "{:?}", session.refusal());
    quiet(&spare);
    assert!(session.try_join(Duration::from_secs(2)));
}
