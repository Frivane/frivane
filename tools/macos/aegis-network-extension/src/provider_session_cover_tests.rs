//! Cover on the held provider path. Agreement is after inner TLS and before
//! PolicyAck. A relay that does not speak the same profile does not move the
//! session to another pin.
use super::relay::{production_bridge, recorder, start_armed_within};
use crate::{
    app_group::CapturedAppGroupInputs,
    provider_session::SessionPhase,
    provider_session_body::{spawn_traced, tests::saved},
    test_fixture::ReadyTree,
    test_relay::{pool::PoolConfig, AckReply, RelayIdentity, TestRelay},
};
use aegis_core::carrier_runtime::PrivacySettings;
use aegis_core::traffic_privacy::general_coupling::ConditionalCoverSettings;
use serde_json::{json, Value};
use std::{
    io::ErrorKind,
    net::{SocketAddr, TcpListener},
    sync::mpsc,
    time::Duration,
};

fn cover(conditional: bool) -> PrivacySettings {
    let mut profile: Value = json!({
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
    });
    if conditional {
        profile["cover_stream"]["conditional_model"] = json!({
            "initial_state": 0,
            "state_weights": [[4, 2, 1], [1, 2, 1]],
            "next_states": [[0, 1, 0], [0, 1, 0]]
        });
    }
    let settings: PrivacySettings = serde_json::from_value(profile).unwrap();
    settings.validate().unwrap();
    if conditional {
        let model = settings
            .cover_stream
            .as_ref()
            .unwrap()
            .conditional_model
            .as_ref()
            .unwrap();
        assert_eq!(
            model,
            &ConditionalCoverSettings {
                initial_state: 0,
                state_weights: vec![vec![4, 2, 1], vec![1, 2, 1]],
                next_states: vec![vec![0, 1, 0], vec![0, 1, 0]],
            }
        );
    }
    settings
}

fn plan_owner(modifier: &str) -> &str {
    match modifier {
        "adaptive_mean" | "adaptive_maximum" | "adaptive_minimax" => "adaptive_channel",
        other => other,
    }
}

fn install(profile: &mut Value, settings: &PrivacySettings, modifier: &str) {
    profile["authenticated_shaping"] = serde_json::to_value(settings).unwrap();
    profile["privacy_plan"] = json!({
        "packet_modifiers": [modifier],
        "framing_budget": {
            "max_payload_bytes": 1024,
            "max_buffer_bytes": 4096,
            "max_wire_bytes_per_direction": 8388608,
            "max_session_ms": 10000,
            "max_queue_delay_ms": 200000
        }
    });
}

fn quiet(listener: &TcpListener) {
    match listener.accept() {
        Err(error) if error.kind() == ErrorKind::WouldBlock => {}
        other => panic!("backup pin was dialed: {other:?}"),
    }
}

fn reaches(conditional: bool) {
    let settings = cover(conditional);
    let listener = TestRelay::bind();
    let relay_addr: SocketAddr = listener.local_addr().unwrap();
    let tree = ReadyTree::pooled_amended(relay_addr, &[], |profile| {
        install(profile, &settings, "cover_stream")
    });
    let config = PoolConfig {
        reply: Some(AckReply::for_tree(&tree)),
        shaping: Some(settings),
        ..PoolConfig::default()
    };
    let relay = TestRelay::spawn_streams(listener, RelayIdentity::for_tree(&tree), config);
    let (trace, _steps) = recorder();
    let (mut session, _phases, _armed) =
        start_armed_within(&tree, production_bridge(), trace, Duration::from_secs(8));
    assert!(
        relay.acks() >= 1,
        "cover profile did not reach an authenticated exchange"
    );
    assert!(session.try_join(Duration::from_secs(2)));
}

#[test]
fn provider_cover_profile_reaches_open_and_policy_ack() {
    reaches(false);
    reaches(true);
}

/// The relay does not agree the cover profile. The session stops on that
/// pin. The spare listener is not dialed, and no unshaped Open is sent.
#[test]
fn provider_cover_mismatch_does_not_dial_another_pin() {
    let settings = cover(false);
    let listener = TestRelay::bind();
    let relay_addr: SocketAddr = listener.local_addr().unwrap();
    let spare = TcpListener::bind("127.0.0.1:0").unwrap();
    spare.set_nonblocking(true).unwrap();
    let tree = ReadyTree::pooled_amended(relay_addr, &[spare.local_addr().unwrap()], |profile| {
        install(profile, &settings, "cover_stream")
    });
    let config = PoolConfig {
        reply: Some(AckReply::for_tree(&tree)),
        ..PoolConfig::default()
    };
    let _relay = TestRelay::spawn_streams(listener, RelayIdentity::for_tree(&tree), config);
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
    let phase = phases.recv_timeout(Duration::from_secs(20)).ok();
    assert_eq!(phase, Some(SessionPhase::Sealed), "{:?}", session.refusal());
    quiet(&spare);
    assert!(session.try_join(Duration::from_secs(2)));
}

fn research(modifier: &str) -> PrivacySettings {
    let mut profile: Value = json!({
        "payload_bytes": 1024,
        "cadence_ms": 10,
        "buffer_bytes": 4096,
        "max_wire_bytes": 8388608,
        "io_timeout_ms": 1000,
        "session_timeout_ms": 10000,
        "max_queue_delay_ms": 10000
    });
    match modifier {
        "bit_traps_service" => {
            profile["bit_traps"] = json!({
                "slots": 64, "cadence_ms": 10, "io_timeout_ms": 10,
                "queue_cap": 256, "service": [[128, 1], [256, 1]]
            });
        }
        "net_shaper_epoch" => {
            profile["net_shaper"] = json!({
                "slots": 64, "cadence_ms": 10, "window_ms": 1000, "io_timeout_ms": 10,
                "queue_cap": 256, "release_cap": 128, "sigma_bytes": 1024,
                "rho_limit_n": "64", "rho_limit_d": "1"
            });
        }
        // B-7 admits a pacing profile only if its whole-session tail refusal
        // stays within the public budget: here 16352 proposals need a public
        // gap of at least ~23.5 means, so 30 ms over a 1 ms mean.
        "poisson_schedule" => {
            profile["cadence_ms"] = json!(30);
            profile["poisson_pacing"] = json!({
                "mean_interval_us": 1000,
                "max_gap_us": 30000
            });
        }
        "constant_cadence" => {
            profile["arrival_envelope"] = json!({
                "burst_bytes": 1024,
                "arrival_rate_bytes_per_second": 100,
                "service_rate_bytes_per_second": 1000,
                "service_latency_ns": 1010000000u64
            });
        }
        "adaptive_mean" | "adaptive_maximum" | "adaptive_minimax" => {
            profile["max_queue_delay_ms"] = json!(30000);
            let mut channel = json!({
                "joint_counts": [[10, 0], [0, 10]],
                "length_bin_upper": [16, 32],
                "actions": [
                    {"padded_bytes": 16, "delay_ms": 1},
                    {"padded_bytes": 32, "delay_ms": 1}
                ],
                "delay_cost_per_ms": 0,
                "cost_budget": 19,
                "optimizer_iterations": 1000,
                "optimizer_gap_millibits": 1,
                "optimizer_timeout_ms": 1000,
                "buffer_bytes": 64,
                "max_wire_bytes": 100000,
                "io_timeout_ms": 300,
                "session_timeout_ms": 2000,
                "max_queue_delay_ms": 30000
            });
            if modifier != "adaptive_mean" {
                channel["cost_budget"] = json!(32);
                channel["objective"] = if modifier == "adaptive_maximum" {
                    json!({"kind": "maximum_information", "leakage_cap_millibits": 500, "cost_gap": 1})
                } else {
                    json!({"kind": "minimax_information", "leakage_gap_millibits": 100, "cost_gap": 1, "cap_programs": 8})
                };
            }
            profile["adaptive_channel"] = channel;
        }
        "liu_channel" => {
            profile["max_queue_delay_ms"] = json!(200000);
            profile["liu_channel"] = json!({
                "class_weights": [1, 3],
                "client_to_server_counts": [[3, 1], [1, 3]],
                "server_to_client_counts": [[3, 1], [1, 3]],
                "target_classes": [],
                "unmatched_traffic_class": 1,
                "policy_ack_class": 1,
                "distortion_microunits": 125000,
                "optimizer_iterations": 2000,
                "optimizer_gap_millibits": 1,
                "optimizer_timeout_ms": 3000,
                "buffer_bytes": 1024,
                "wire_batch_bytes": 1024,
                "max_wire_bytes": 100000,
                "io_timeout_ms": 100,
                "session_timeout_ms": 10000,
                "max_queue_delay_ms": 200000
            });
        }
        other => panic!("not a research schedule: {other}"),
    }
    let settings: PrivacySettings = serde_json::from_value(profile).unwrap();
    settings.validate().unwrap();
    settings
}

/// Poisson frame pacing and the arrival envelope reach PolicyAck on the
/// held pin. The adapter is the same post-TLS agreement as cover.
#[test]
fn provider_poisson_and_arrival_reach_authenticated_exchange() {
    for modifier in ["poisson_schedule", "constant_cadence"] {
        let settings = research(modifier);
        let listener = TestRelay::bind();
        let relay_addr: SocketAddr = listener.local_addr().unwrap();
        let tree = ReadyTree::pooled_amended(relay_addr, &[], |profile| {
            install(profile, &settings, plan_owner(modifier))
        });
        let config = PoolConfig {
            reply: Some(AckReply::for_tree(&tree)),
            shaping: Some(settings),
            ..PoolConfig::default()
        };
        let relay = TestRelay::spawn_streams(listener, RelayIdentity::for_tree(&tree), config);
        let (trace, _steps) = recorder();
        let (mut session, _phases, _armed) =
            start_armed_within(&tree, production_bridge(), trace, Duration::from_secs(8));
        assert!(
            relay.acks() >= 1,
            "{modifier} did not reach an authenticated exchange"
        );
        assert!(session.try_join(Duration::from_secs(2)));
    }
}

/// Mean, maximum, and minimax adaptive channels, and Liu, reach PolicyAck.
/// Liu's class is the policy class, fixed before the held key is used.
#[test]
fn provider_adaptive_and_liu_reach_authenticated_exchange() {
    for modifier in [
        "adaptive_mean",
        "adaptive_maximum",
        "adaptive_minimax",
        "liu_channel",
    ] {
        let settings = research(modifier);
        let listener = TestRelay::bind();
        let relay_addr: SocketAddr = listener.local_addr().unwrap();
        let tree = ReadyTree::pooled_amended(relay_addr, &[], |profile| {
            install(profile, &settings, plan_owner(modifier))
        });
        let config = PoolConfig {
            reply: Some(AckReply::for_tree(&tree)),
            shaping: Some(settings),
            ..PoolConfig::default()
        };
        let relay = TestRelay::spawn_streams(listener, RelayIdentity::for_tree(&tree), config);
        let (trace, _steps) = recorder();
        let (mut session, _phases, _armed) =
            start_armed_within(&tree, production_bridge(), trace, Duration::from_secs(20));
        assert!(
            relay.acks() >= 1,
            "{modifier} did not reach an authenticated exchange"
        );
        assert!(session.try_join(Duration::from_secs(2)));
    }
}

/// A research profile the relay does not agree is terminal on that pin.
/// The spare is not dialed, and the session does not continue unshaped.
#[test]
fn research_shaping_mismatch_does_not_dial_another_pin() {
    for modifier in [
        "bit_traps_service",
        "net_shaper_epoch",
        "poisson_schedule",
        "constant_cadence",
        "adaptive_mean",
        "adaptive_maximum",
        "adaptive_minimax",
        "liu_channel",
    ] {
        let settings = research(modifier);
        let listener = TestRelay::bind();
        let relay_addr: SocketAddr = listener.local_addr().unwrap();
        let spare = TcpListener::bind("127.0.0.1:0").unwrap();
        spare.set_nonblocking(true).unwrap();
        let tree =
            ReadyTree::pooled_amended(relay_addr, &[spare.local_addr().unwrap()], |profile| {
                install(profile, &settings, plan_owner(modifier))
            });
        let config = PoolConfig {
            reply: Some(AckReply::for_tree(&tree)),
            ..PoolConfig::default()
        };
        let _relay = TestRelay::spawn_streams(listener, RelayIdentity::for_tree(&tree), config);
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
        let phase = phases.recv_timeout(Duration::from_secs(20)).ok();
        assert_eq!(
            phase,
            Some(SessionPhase::Sealed),
            "{modifier} {:?}",
            session.refusal()
        );
        quiet(&spare);
        assert!(session.try_join(Duration::from_secs(2)));
    }
}
