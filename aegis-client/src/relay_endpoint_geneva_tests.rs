//! Fallback rung of a selected outer Geneva request in the TCP carrier pool.
use super::*;
use aegis_core::{
    carrier_program::{CarrierProgramSettings, CarrierRoute},
    relay_geneva::{OuterGenevaActivation, RelayOuterGenevaSettings},
    RelayEndpointSettings,
};
use std::net::Ipv4Addr;

fn request(activation: OuterGenevaActivation) -> RelayOuterGenevaSettings {
    RelayOuterGenevaSettings {
        strategy: "[IP:ttl:64]-duplicate(,)-|".into(),
        interface: "eth0".into(),
        local_address: Ipv4Addr::new(192, 0, 2, 2),
        local_mac: [2, 0, 0, 0, 0, 2],
        next_hop_mac: [2, 0, 0, 0, 0, 3],
        outbound_queue: 414,
        inbound_queue: 415,
        socket_mark: 0xae9,
        max_duration_secs: 900,
        activation,
    }
}

fn endpoint(server: &str) -> RelayEndpointSettings {
    RelayEndpointSettings {
        server: server.into(),
        server_name: "relay.example".into(),
        masque_server: None,
        masque_server_name: None,
    }
}

fn pool_settings(activation: Option<OuterGenevaActivation>) -> RelaySettings {
    RelaySettings {
        endpoints: vec![endpoint("192.0.2.3:443"), endpoint("192.0.2.4:443")],
        outer_geneva: activation.map(request),
        ..RelaySettings::default()
    }
}

#[test]
fn absent_or_always_request_keeps_the_pool_unchanged() {
    for activation in [None, Some(OuterGenevaActivation::Always)] {
        let settings = pool_settings(activation);
        assert_eq!(
            effective_relay_tcp_endpoints(&settings),
            effective_relay_endpoints(&settings)
        );
        for endpoint in effective_relay_tcp_endpoints(&settings) {
            assert!(!endpoint.outer_geneva);
            // `always` keeps the selected request on every dial.
            let selected = relay_settings_for_endpoint(&settings, &endpoint);
            assert_eq!(selected.outer_geneva.is_some(), activation.is_some());
        }
    }
}

#[test]
fn fallback_appends_one_geneva_rung_per_endpoint_after_the_whole_chrome_pool() {
    let settings = pool_settings(Some(OuterGenevaActivation::Fallback));
    let pool = effective_relay_tcp_endpoints(&settings);
    let rungs: Vec<_> = pool
        .iter()
        .map(|e| (e.server.as_str(), e.outer_geneva))
        .collect();
    assert_eq!(
        rungs,
        [
            ("192.0.2.3:443", false),
            ("192.0.2.4:443", false),
            ("192.0.2.3:443", true),
            ("192.0.2.4:443", true),
        ]
    );
    // The rung keeps the endpoint identity, TLS name and route of its twin.
    assert_eq!(pool[2].id, pool[0].id);
    assert_eq!(pool[2].server_name, pool[0].server_name);
    // UDP and the shared pool never receive a Geneva rung.
    assert!(effective_relay_endpoints(&settings)
        .iter()
        .chain(effective_relay_udp_endpoints(&settings).iter())
        .all(|e| !e.outer_geneva));
}

#[test]
fn ordinary_rung_drops_the_request_and_geneva_rung_keeps_it_byte_identical() {
    let settings = pool_settings(Some(OuterGenevaActivation::Fallback));
    let pool = effective_relay_tcp_endpoints(&settings);
    let plain = relay_settings_for_endpoint(&settings, &pool[0]);
    assert!(plain.outer_geneva.is_none());
    let geneva = relay_settings_for_endpoint(&settings, &pool[2]);
    // Runtime authorization compares the digest of exactly this request
    // with the installed configuration; the projection must not alter it.
    assert_eq!(
        serde_json::to_vec(geneva.outer_geneva.as_ref().unwrap()).unwrap(),
        serde_json::to_vec(settings.outer_geneva.as_ref().unwrap()).unwrap()
    );
    assert_eq!(geneva.server, "192.0.2.3:443");
}

#[test]
fn only_literal_ipv4_direct_routes_get_a_rung() {
    let mut settings = pool_settings(Some(OuterGenevaActivation::Fallback));
    settings.endpoints = vec![
        endpoint("192.0.2.3:443"),
        endpoint("[2001:db8::3]:443"),
        endpoint("relay.example:443"),
        endpoint("192.0.2.5:443"),
        endpoint("192.0.2.6:443"),
    ];
    settings.carrier_program = Some(CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 1,
            },
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 2,
            },
            CarrierRoute {
                channel: CarrierChannel::FrontedH2,
                endpoint_index: 3,
            },
            CarrierRoute {
                channel: CarrierChannel::MasqueQuic,
                endpoint_index: 4,
            },
        ],
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
    let rungs: Vec<_> = effective_relay_tcp_endpoints(&settings)
        .into_iter()
        .filter(|e| e.outer_geneva)
        .map(|e| e.server)
        .collect();
    assert_eq!(rungs, ["192.0.2.3:443"]);
}

#[test]
fn breakers_reach_the_geneva_rung_only_after_a_chrome_block_and_return_after_cooldown() {
    use aegis_core::brain::carrier_failover::{
        CarrierFailover, CarrierFailoverSettings, CarrierOutcome, CarrierSignal, NetworkKey,
    };
    use std::time::{Duration, Instant};
    let settings = pool_settings(Some(OuterGenevaActivation::Fallback));
    let pool = effective_relay_tcp_endpoints(&settings);
    let policy = CarrierFailoverSettings {
        base_cooldown_ms: 1_000,
        max_cooldown_ms: 8_000,
        ..Default::default()
    };
    let mut brain = CarrierFailover::new(policy, pool.len()).unwrap();
    let net = NetworkKey::UNKNOWN;
    let t0 = Instant::now();
    let ms = Duration::from_millis;
    let rungs =
        |order: &[usize]| -> Vec<bool> { order.iter().map(|&i| pool[i].outer_geneva).collect() };
    // Healthy network: the selected runtime is never reached first.
    assert_eq!(
        rungs(&brain.plan(net, t0).order),
        [false, false, true, true]
    );
    // Both ordinary carriers are cut before authentication (an SNI reset).
    for carrier in [0, 1] {
        brain.record(
            net,
            carrier,
            CarrierOutcome::Failed(CarrierSignal::HandshakeReset),
            t0,
        );
    }
    brain.record(net, 2, CarrierOutcome::Opened, t0);
    let blocked = brain.plan(net, t0 + ms(10));
    assert_eq!(rungs(&blocked.order), [true, true, false, false]);
    assert_eq!(blocked.trial, None);
    // After the cooldown one session probes the ordinary carrier first.
    let after = t0 + ms(1_001);
    let trial = brain.plan(net, after);
    assert_eq!(trial.trial, Some(0));
    assert!(!pool[trial.order[0]].outer_geneva);
    brain.record(net, 0, CarrierOutcome::Opened, after);
    assert_eq!(
        rungs(&brain.plan(net, after + ms(1)).order),
        [false, false, true, true]
    );
}
