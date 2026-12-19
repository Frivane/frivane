//! Activation mode of the selected outer request: wire compatibility of the
//! original `always` request and the admission rules of `fallback`.
use super::*;

fn request() -> RelayOuterGenevaSettings {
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
        activation: OuterGenevaActivation::Always,
    }
}

fn endpoint(server: &str) -> crate::RelayEndpointSettings {
    crate::RelayEndpointSettings {
        server: server.into(),
        server_name: "relay.test".into(),
        masque_server: None,
        masque_server_name: None,
    }
}

fn selected(activation: OuterGenevaActivation) -> crate::Settings {
    let mut s = crate::Settings {
        mode: crate::Mode::Relay,
        ..Default::default()
    };
    s.ingress.allow_fallback = false;
    s.ingress.wide.enabled = true;
    s.ingress.wide.platform_backend = crate::WidePlatformBackend::LinuxRedirect;
    s.relay.server = "192.0.2.3:443".into();
    s.relay.ca_cert = Some("public-ca.pem".into());
    s.relay.transport_priority = vec![crate::TunnelTransportFamily::GrpcStream];
    s.relay.udp_transport_priority = Some(vec![crate::TunnelTransportFamily::GrpcDatagram]);
    s.relay.tls_backend = crate::RelayTlsBackend::Rustls;
    s.relay.inner_tls = Some(crate::secure_channel::ClientSettings {
        kx_floor: None,
        server_name: "relay.test".into(),
        server_ca: "inner-ca.pem".into(),
        cert: "identity.pem".into(),
        key: "identity.key".into(),
    });
    s.relay.endpoints = vec![endpoint("192.0.2.3:443")];
    s.relay.carrier_failover = Some(Default::default());
    let mut r = request();
    r.activation = activation;
    s.relay.outer_geneva = Some(r);
    s
}

#[test]
fn always_request_serializes_exactly_as_before() {
    // Installed profiles pin the digest of this serialization: the new field
    // must not appear for the original meaning.
    let text = serde_json::to_string(&request()).unwrap();
    assert!(!text.contains("activation"));
    let parsed: RelayOuterGenevaSettings = serde_json::from_str(&text).unwrap();
    assert_eq!(parsed.activation, OuterGenevaActivation::Always);
    assert!(!parsed.is_fallback());
}

#[test]
fn fallback_request_round_trips_and_unknown_modes_refuse() {
    let mut r = request();
    r.activation = OuterGenevaActivation::Fallback;
    let text = serde_json::to_string(&r).unwrap();
    assert!(text.contains("\"activation\":\"fallback\""));
    let parsed: RelayOuterGenevaSettings = serde_json::from_str(&text).unwrap();
    assert!(parsed.is_fallback());
    let unknown = text.replace("\"fallback\"", "\"sometimes\"");
    assert!(serde_json::from_str::<RelayOuterGenevaSettings>(&unknown).is_err());
}

#[test]
fn fallback_keeps_every_selected_rule_and_needs_carrier_breakers() {
    let fallback = selected(OuterGenevaActivation::Fallback);
    fallback.validate_relay_outer_geneva_policy(true).unwrap();
    assert!(fallback.validate_relay_outer_geneva_policy(false).is_err());

    let mut s = fallback.clone();
    s.relay.carrier_failover = None;
    assert!(s.validate_relay_outer_geneva_policy(true).is_err());
    // `always` keeps its original admission without carrier failover.
    let mut always = selected(OuterGenevaActivation::Always);
    always.relay.carrier_failover = None;
    always.validate_relay_outer_geneva_policy(true).unwrap();
    // One relay is enough for breakers only with the fallback rung.
    let mut always = selected(OuterGenevaActivation::Always);
    assert!(always.validate_relay_outer_geneva_policy(true).is_err());
    always.relay.endpoints.push(endpoint("192.0.2.4:443"));
    always.validate_relay_outer_geneva_policy(true).unwrap();
    // Eight relays plus their rungs fill the carrier bound; nine exceed it.
    let mut wide = fallback.clone();
    wide.relay.endpoints = (1..=8)
        .map(|i| endpoint(&format!("192.0.2.{}:443", 10 + i)))
        .collect();
    wide.validate_relay_outer_geneva_policy(true).unwrap();
    wide.relay.endpoints.push(endpoint("192.0.2.30:443"));
    assert!(wide.validate_relay_outer_geneva_policy(true).is_err());

    let mut s = fallback.clone();
    s.relay.endpoint_bandit = Some(crate::RelayEndpointBanditSettings {
        algorithm: crate::brain::recent_routes::paper_bandit::PaperAlgorithm::SlidingWindow {
            rounds: 16,
            xi: 1.0,
        },
        max_profiles: 4,
        max_contexts_per_profile: 4,
        pre_auth_block_ms: 1000,
        dependency_policy: None,
        topology_snapshot: None,
    });
    assert!(s.validate_relay_outer_geneva_policy(true).is_err());

    // QUIC/MASQUE stay outside the TCP engine in both modes.
    let mut s = fallback.clone();
    s.relay.transport_priority = vec![
        crate::TunnelTransportFamily::GrpcStream,
        crate::TunnelTransportFamily::MasqueDerived,
    ];
    assert!(s.validate_relay_outer_geneva_policy(true).is_err());
    let mut s = fallback.clone();
    s.relay.udp_transport_priority = Some(vec![crate::TunnelTransportFamily::MasqueDerived]);
    assert!(s.validate_relay_outer_geneva_policy(true).is_err());

    // IPv6 relay endpoints remain refused for the selected engine.
    let mut s = fallback.clone();
    s.relay.server = "[2001:db8::3]:443".into();
    assert!(s.validate_relay_outer_geneva_policy(true).is_err());
    let mut s = fallback;
    s.relay.endpoints = vec![endpoint("192.0.2.3:443"), endpoint("[2001:db8::4]:443")];
    assert!(s.validate_relay_outer_geneva_policy(true).is_err());
}
