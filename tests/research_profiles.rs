//! Shared *test-only* secure-relay admission inventory. Never stack owners.
use aegis_core::carrier_runtime::PrivacySettings;
use aegis_core::traffic_privacy::{
    adaptive_channel::{Action, AdaptiveObjective, AdaptiveSettings},
    bittraps::BitTrapsSettings,
    cover_stream::{CoverEpochPlan, CoverStreamSettings},
    general_coupling::ConditionalCoverSettings,
    netshaper::NetShaperConfig,
    network_calculus_guard,
    poisson::PoissonPacing,
};

pub fn profiles() -> Vec<(&'static str, PrivacySettings)> {
    let base = PrivacySettings {
        payload_bytes: 4096,
        cadence_ms: 1,
        buffer_bytes: 16384,
        max_wire_bytes: 67_108_864,
        io_timeout_ms: 1000,
        session_timeout_ms: 30_000,
        max_queue_delay_ms: 3_000_000,
        poisson_pacing: None,
        net_shaper: None,
        adaptive_channel: None,
        arrival_envelope: None,
        cover_stream: None,
        bit_traps: None,
        liu_channel: None,
    };
    let mut net = base.clone();
    net.net_shaper = Some(NetShaperConfig {
        slots: 64,
        cadence_ms: 100,
        window_ms: 7000,
        io_timeout_ms: 100,
        queue_cap: 256,
        release_cap: 128,
        sigma_bytes: 1024,
        rho_limit_n: "64".into(),
        rho_limit_d: "1".into(),
        privacy_budget: None,
        epoch_stream: None,
    });
    let mut bit = base.clone();
    bit.bit_traps = Some(BitTrapsSettings {
        slots: 64,
        cadence_ms: 100,
        io_timeout_ms: 100,
        queue_cap: 256,
        service: vec![(128, 1), (256, 1)],
        epoch_stream: None,
    });
    let mut adaptive = base.clone();
    adaptive.adaptive_channel = Some(AdaptiveSettings {
        objective: None,
        joint_counts: vec![vec![10, 0], vec![0, 10]],
        length_bin_upper: vec![128, 256],
        actions: vec![
            Action {
                padded_bytes: 128,
                delay_ms: 0,
            },
            Action {
                padded_bytes: 256,
                delay_ms: 0,
            },
        ],
        delay_cost_per_ms: 0,
        cost_budget: 256,
        optimizer_iterations: 1000,
        optimizer_gap_millibits: 1,
        optimizer_timeout_ms: 1000,
        buffer_bytes: 1024,
        max_wire_bytes: 1_048_576,
        io_timeout_ms: 1000,
        session_timeout_ms: 10_000,
        max_queue_delay_ms: 3_000_000,
    });
    let mut cover = base.clone();
    cover.cover_stream = Some(CoverStreamSettings {
        epoch_stream: None,
        tokens: vec![vec![65], vec![66], vec![67]],
        weights: vec![4, 2, 1],
        conditional_model: None,
        capacity: 33,
        horizon: 1024,
        max_records: 32,
        buffer_bytes: 1024,
        max_wire_bytes: 32768,
        io_timeout_ms: 1000,
        session_timeout_ms: 10_000,
    });
    let mut conditional = cover.clone();
    let c = conditional.cover_stream.as_mut().unwrap();
    c.weights = vec![2, 1, 1];
    c.conditional_model = Some(ConditionalCoverSettings {
        initial_state: 0,
        state_weights: vec![c.weights.clone(), vec![1, 2, 1]],
        next_states: vec![vec![0, 1, 0], vec![0, 1, 0]],
    });
    let mut cover_epochs = cover.clone();
    cover_epochs.cover_stream.as_mut().unwrap().epoch_stream = Some(CoverEpochPlan {
        version: 2,
        epochs: 2,
    });
    let mut conditional_epochs = conditional.clone();
    conditional_epochs
        .cover_stream
        .as_mut()
        .unwrap()
        .epoch_stream = Some(CoverEpochPlan {
        version: 2,
        epochs: 2,
    });
    let mut maximum = adaptive.clone();
    maximum.adaptive_channel.as_mut().unwrap().objective =
        Some(AdaptiveObjective::MaximumInformation {
            leakage_cap_millibits: 500,
            cost_gap: 1,
        });
    let mut minimax = adaptive.clone();
    minimax.adaptive_channel.as_mut().unwrap().objective =
        Some(AdaptiveObjective::MinimaxInformation {
            leakage_gap_millibits: 100,
            cost_gap: 1,
            cap_programs: 8,
        });
    let mut nc = base.clone();
    nc.arrival_envelope = Some(network_calculus_guard::Settings {
        burst_bytes: 4096,
        arrival_rate_bytes_per_second: 0,
        service_rate_bytes_per_second: 1024,
        service_latency_ns: 1_001_000_000,
    });
    let mut pacing = base;
    pacing.cadence_ms = 1000;
    pacing.poisson_pacing = Some(PoissonPacing {
        mean_interval_us: 1000,
        max_gap_us: 1_000_000,
    });
    let liu = serde_json::from_value(serde_json::json!({
        "payload_bytes":2,"cadence_ms":1,"buffer_bytes":1024,"max_wire_bytes":100000,
        "io_timeout_ms":2000,"session_timeout_ms":10000,"max_queue_delay_ms":3000000,
        "liu_channel":{"class_weights":[1,3],"client_to_server_counts":[[3,1],[1,3]],
        "server_to_client_counts":[[3,1],[1,3]],"target_classes":[],"unmatched_traffic_class":0,
        "policy_ack_class":1,"distortion_microunits":125000,"optimizer_iterations":2000,
        "optimizer_gap_millibits":1,"optimizer_timeout_ms":3000,"buffer_bytes":1024,
        "wire_batch_bytes":1024,"max_wire_bytes":100000,"io_timeout_ms":2000,
        "session_timeout_ms":10000,"max_queue_delay_ms":3000000}
    }))
    .unwrap();
    vec![
        ("netshaper", net),
        ("bit-traps", bit),
        ("adaptive-mean", adaptive),
        ("cover-memoryless", cover),
        ("cover-conditional", conditional),
        ("cover-memoryless-epochs", cover_epochs),
        ("cover-conditional-epochs", conditional_epochs),
        ("adaptive-maximum", maximum),
        ("adaptive-minimax", minimax),
        ("nc-guard", nc),
        ("poisson-pacing", pacing),
        ("liu", liu),
    ]
}
