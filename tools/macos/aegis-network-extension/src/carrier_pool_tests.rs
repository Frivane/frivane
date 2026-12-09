//! v40 (CP-D3 M1, D2): the signed carrier pool's admission, its per-pin held
//! connectors and the ECH rotation of a pin's TLS name.
use super::*;
use aegis_core::{
    brain::carrier_failover::CarrierFailoverSettings, secure_channel::ClientSettings,
    RelayEndpointSettings, RelayTlsBackend, TunnelTransportFamily,
};
use serde_json::json;

const EDGE: &str = "edge.fronted.test";

fn privacy(extra: serde_json::Value) -> aegis_core::carrier_runtime::PrivacySettings {
    let mut value = json!({
        "payload_bytes": 1024,
        "cadence_ms": 10,
        "buffer_bytes": 4096,
        "max_wire_bytes": 8388608,
        "io_timeout_ms": 1000,
        "session_timeout_ms": 10000,
        "max_queue_delay_ms": 10000
    });
    if let serde_json::Value::Object(extra) = extra {
        for (key, item) in extra {
            value[key] = item;
        }
    }
    serde_json::from_value(value).expect("privacy fixture")
}

fn endpoint(server: &str, name: &str) -> RelayEndpointSettings {
    RelayEndpointSettings {
        server: server.into(),
        server_name: name.into(),
        masque_server: None,
        masque_server_name: None,
    }
}

/// The relay settings a signed v4 pool renders to: `pins` with their TLS
/// names, the primary first, and the default failover policy for two or
/// more pins.
fn pool(pins: &[(&str, &str)]) -> RelaySettings {
    RelaySettings {
        server: pins[0].0.into(),
        server_name: pins[0].1.into(),
        endpoints: pins.iter().map(|(pin, name)| endpoint(pin, name)).collect(),
        ca_cert: Some("/nonexistent/outer-ca.pem".into()),
        inner_tls: Some(ClientSettings {
            kx_floor: None,
            server_name: "origin.test".into(),
            server_ca: "/nonexistent/inner-ca.pem".into(),
            cert: "/nonexistent/device.pem".into(),
            key: "/nonexistent/device.key".into(),
        }),
        transport_priority: vec![TunnelTransportFamily::GrpcStream],
        udp_transport_priority: Some(vec![TunnelTransportFamily::GrpcDatagram]),
        tls_backend: RelayTlsBackend::Rustls,
        carrier_failover: (pins.len() >= 2).then(CarrierFailoverSettings::default),
        ..RelaySettings::default()
    }
}

fn outer_ca() -> Vec<u8> {
    rcgen::generate_simple_self_signed(vec!["relay.test".into()])
        .unwrap()
        .cert
        .pem()
        .into_bytes()
}

/// The backend a signed enrolled profile renders holds Chrome-class outer
/// connectors in the provider (which always builds `chrome-like-tls`), from
/// the same held CA; an explicit rustls keeps rustls.
#[test]
fn enrolled_profile_backend_holds_chrome_class_outer_connectors() {
    let mut settings = pool(&[
        ("192.0.2.10:443", "relay.test"),
        ("198.51.100.20:443", EDGE),
    ]);
    settings.tls_backend = RelayTlsBackend::ChromeLikeExperimental;
    let held = HeldCarriers::from_held(&settings, &outer_ca()).unwrap();
    let expected = if cfg!(feature = "chrome-like-tls") {
        RelayTlsBackend::ChromeLikeExperimental
    } else {
        RelayTlsBackend::Rustls
    };
    for index in 0..held.len() {
        assert_eq!(held.get(index).unwrap().connector().backend(), expected);
    }
    settings.tls_backend = RelayTlsBackend::Rustls;
    let held = HeldCarriers::from_held(&settings, &outer_ca()).unwrap();
    assert_eq!(
        held.primary().connector().backend(),
        RelayTlsBackend::Rustls
    );
}

#[test]
fn a_signed_pool_preloads_one_held_connector_per_exact_pin_in_profile_order() {
    let settings = pool(&[
        ("192.0.2.10:443", "relay.test"),
        ("198.51.100.20:443", EDGE),
        ("198.51.100.21:443", EDGE),
    ]);
    let held = HeldCarriers::from_held(&settings, &outer_ca()).unwrap();
    assert_eq!(held.len(), 3);
    assert_eq!(
        held.pins(),
        vec![
            "192.0.2.10:443".parse::<SocketAddr>().unwrap(),
            "198.51.100.20:443".parse().unwrap(),
            "198.51.100.21:443".parse().unwrap(),
        ]
    );
    assert_eq!(held.primary().peer(), held.pins()[0]);
    // Each pin dials with its own TLS name and no pool policy: one
    // attempt is admitted exactly as a single carrier is.
    for (index, name) in [(0, "relay.test"), (1, EDGE), (2, EDGE)] {
        let carrier = held.get(index).unwrap();
        assert_eq!(carrier.relay().server, carrier.peer().to_string());
        assert_eq!(carrier.relay().server_name, name);
        assert!(carrier.relay().endpoints.is_empty());
        assert!(carrier.relay().carrier_failover.is_none());
        assert!(carrier.relay().validate_inner_tls_transport().is_ok());
        // The pin's request names its own authority.
        let request = aegis_client::prepared_outer_tls::h2_carrier_request_from_held(
            carrier.relay(),
            None,
            aegis_core::https_bridge::Purpose::Traffic,
        )
        .unwrap();
        assert_eq!(request.uri().host(), Some(name));
    }
    assert!(held.get(3).is_none());
    // A single pin is the pool of one, exactly as before.
    let single = pool(&[("192.0.2.10:443", "relay.test")]);
    let held = HeldCarriers::from_held(&single, &outer_ca()).unwrap();
    assert_eq!(
        held.pins(),
        vec!["192.0.2.10:443".parse::<std::net::SocketAddr>().unwrap()]
    );
}

#[test]
fn a_pool_that_is_not_exact_numeric_and_primary_first_is_refused() {
    let ca = outer_ca();
    let refused = |settings: &RelaySettings| HeldCarriers::from_held(settings, &ca).is_err();
    let good = pool(&[
        ("192.0.2.10:443", "relay.test"),
        ("198.51.100.20:443", EDGE),
    ]);
    assert!(!refused(&good));
    // No explicit pool (a v3 profile), or the primary not first.
    let mut empty = good.clone();
    empty.endpoints.clear();
    assert!(refused(&empty));
    let mut reordered = good.clone();
    reordered.endpoints.swap(0, 1);
    assert!(refused(&reordered));
    // A name instead of a numeric pin (no DNS outside the tunnel), a zero
    // port, an unspecified, multicast or broadcast address.
    for bad in [
        "edge.fronted.test:443",
        "198.51.100.20:0",
        "0.0.0.0:443",
        "224.0.0.1:443",
        "255.255.255.255:443",
        "[::]:443",
    ] {
        let mut settings = good.clone();
        settings.endpoints[1].server = bad.into();
        assert!(refused(&settings), "{bad}");
    }
    // A repeated pin: the pool is exact, each pin once.
    let mut repeated = good.clone();
    repeated.endpoints[1] = endpoint("192.0.2.10:443", EDGE);
    assert!(refused(&repeated));
    // The one exception is a different transport on that socket: the own
    // server's enrolled QUIC (UDP) twin of its direct H2 (TCP) pin.
    let mut twin = pool(&[
        ("192.0.2.10:443", "relay.test"),
        ("192.0.2.10:443", "relay.test"),
    ]);
    twin.carrier_program = Some(aegis_core::carrier_program::CarrierProgramSettings {
        routes: vec![
            aegis_core::carrier_program::CarrierRoute {
                channel: aegis_core::carrier_program::CarrierChannel::MasqueQuic,
                endpoint_index: 1,
            },
            aegis_core::carrier_program::CarrierRoute {
                channel: aegis_core::carrier_program::CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
        ],
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
    let held = HeldCarriers::from_held(&twin, &ca).unwrap();
    assert_eq!(held.len(), 2);
    assert_eq!(held.pins(), vec![held.pins()[0]; 2]);
    assert_eq!(
        held.endpoint_ids(),
        vec![
            aegis_client::relay_endpoint_policy::EndpointId(1),
            aegis_client::relay_endpoint_policy::EndpointId(0)
        ]
    );
    let mut two_tcp = twin.clone();
    two_tcp.carrier_program.as_mut().unwrap().routes[0].channel =
        aegis_core::carrier_program::CarrierChannel::HttpsWs;
    assert!(refused(&two_tcp));
    // An empty TLS name.
    let mut unnamed = good.clone();
    unnamed.endpoints[1].server_name = " ".into();
    assert!(refused(&unnamed));
    // More pins than the guard's bound.
    let pins: Vec<String> = (0..=MAX_PINS)
        .map(|n| format!("198.51.100.{n}:443"))
        .collect();
    let mut oversized = pool(&[("198.51.100.0:443", "relay.test")]);
    oversized.endpoints = pins.iter().map(|pin| endpoint(pin, "relay.test")).collect();
    assert!(refused(&oversized));
    // An endpoint bandit is admitted from held bytes. Failover beside it
    // still refuses before a connector exists. One owned schedule may sit
    // beside the bandit. A mix still refuses.
    let mut bandit = good.clone();
    bandit.carrier_failover = None;
    bandit.endpoint_bandit = Some(aegis_core::RelayEndpointBanditSettings {
        algorithm: aegis_core::brain::recent_routes::paper_bandit::PaperAlgorithm::SlidingWindow {
            rounds: 16,
            xi: 1.0,
        },
        max_profiles: 16,
        max_contexts_per_profile: 16,
        pre_auth_block_ms: 1000,
        dependency_policy: None,
        topology_snapshot: None,
    });
    let admitted = HeldCarriers::from_held(&bandit, &ca).unwrap();
    assert_eq!(admitted.len(), 2);
    assert_eq!(
        admitted.endpoint_ids(),
        vec![
            aegis_client::relay_endpoint_policy::EndpointId(0),
            aegis_client::relay_endpoint_policy::EndpointId(1),
        ]
    );
    let mut both = bandit.clone();
    both.carrier_failover =
        Some(aegis_core::brain::carrier_failover::CarrierFailoverSettings::default());
    assert!(refused(&both));
    let mut shaped = good.clone();
    shaped.authenticated_shaping = Some(privacy(json!({})));
    assert!(
        HeldCarriers::from_held(&shaped, &ca).is_ok(),
        "the constant FIFO is an owned schedule"
    );
    let mut bandit_cadence = bandit.clone();
    bandit_cadence.authenticated_shaping = shaped.authenticated_shaping.clone();
    assert!(
        HeldCarriers::from_held(&bandit_cadence, &ca).is_ok(),
        "a bandit beside the constant FIFO is admitted"
    );
    let mut cover = good.clone();
    cover.authenticated_shaping = Some(privacy(json!({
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
    })));
    assert!(
        HeldCarriers::from_held(&cover, &ca).is_ok(),
        "memoryless cover is an owned schedule"
    );
    let mut bandit_cover = bandit.clone();
    bandit_cover.authenticated_shaping = cover.authenticated_shaping.clone();
    assert!(
        HeldCarriers::from_held(&bandit_cover, &ca).is_ok(),
        "a bandit beside cover is admitted"
    );
    assert!(!crate::authorized_stream::sfu_opaque_shaping(
        cover.authenticated_shaping.as_ref().unwrap()
    ));
    assert!(crate::authorized_stream::sfu_opaque_shaping(
        shaped.authenticated_shaping.as_ref().unwrap()
    ));
    let mut conditional = cover.authenticated_shaping.clone().unwrap();
    conditional.cover_stream.as_mut().unwrap().conditional_model = Some(
        aegis_core::traffic_privacy::general_coupling::ConditionalCoverSettings {
            initial_state: 0,
            state_weights: vec![vec![4, 2, 1], vec![1, 2, 1]],
            next_states: vec![vec![0, 1, 0], vec![0, 1, 0]],
        },
    );
    let mut conditional_relay = cover.clone();
    conditional_relay.authenticated_shaping = Some(conditional);
    assert!(HeldCarriers::from_held(&conditional_relay, &ca).is_ok());
    let mut bit = good.clone();
    bit.authenticated_shaping = Some(privacy(json!({
        "bit_traps": {
            "slots": 64,
            "cadence_ms": 10,
            "io_timeout_ms": 10,
            "queue_cap": 256,
            "service": [[128, 1], [256, 1]]
        }
    })));
    assert!(
        HeldCarriers::from_held(&bit, &ca).is_ok(),
        "BIT-TRAPS is an owned schedule"
    );
    let mut net = good.clone();
    net.authenticated_shaping = Some(privacy(json!({
        "net_shaper": {
            "slots": 64,
            "cadence_ms": 10,
            "window_ms": 1000,
            "io_timeout_ms": 10,
            "queue_cap": 256,
            "release_cap": 128,
            "sigma_bytes": 1024,
            "rho_limit_n": "64",
            "rho_limit_d": "1"
        }
    })));
    assert!(
        HeldCarriers::from_held(&net, &ca).is_ok(),
        "NetShaper is an owned schedule"
    );
    let mut mixed = bit.authenticated_shaping.clone().unwrap();
    mixed.cover_stream = cover
        .authenticated_shaping
        .as_ref()
        .unwrap()
        .cover_stream
        .clone();
    let mut mixed_relay = good.clone();
    mixed_relay.authenticated_shaping = Some(mixed);
    assert!(refused(&mixed_relay), "mixed owners stay refused");
    let mut poisson = good.clone();
    // A pacing profile B-7 admits: the public gap covers the session tail.
    poisson.authenticated_shaping = Some(privacy(json!({
        "cadence_ms": 30,
        "poisson_pacing": {"mean_interval_us": 1000, "max_gap_us": 30000}
    })));
    assert!(
        HeldCarriers::from_held(&poisson, &ca).is_ok(),
        "Poisson frame pacing is an owned schedule"
    );
    assert!(crate::authorized_stream::sfu_opaque_shaping(
        poisson.authenticated_shaping.as_ref().unwrap()
    ));
    let mut arrival = good.clone();
    arrival.authenticated_shaping = Some(privacy(json!({
        "arrival_envelope": {
            "burst_bytes": 1024,
            "arrival_rate_bytes_per_second": 100,
            "service_rate_bytes_per_second": 1000,
            "service_latency_ns": 1010000000u64
        }
    })));
    assert!(
        HeldCarriers::from_held(&arrival, &ca).is_ok(),
        "an arrival envelope on the constant FIFO is an owned schedule"
    );
    let mut paced_cover = poisson.authenticated_shaping.clone().unwrap();
    paced_cover.cover_stream = cover
        .authenticated_shaping
        .as_ref()
        .unwrap()
        .cover_stream
        .clone();
    let mut paced_cover_relay = good.clone();
    paced_cover_relay.authenticated_shaping = Some(paced_cover);
    assert!(
        refused(&paced_cover_relay),
        "pacing mixed with cover stays refused"
    );
    let mut paced_arrival = poisson.authenticated_shaping.unwrap();
    paced_arrival.arrival_envelope = arrival.authenticated_shaping.unwrap().arrival_envelope;
    let mut paced_arrival_relay = good.clone();
    paced_arrival_relay.authenticated_shaping = Some(paced_arrival);
    assert!(
        refused(&paced_arrival_relay),
        "pacing mixed with an arrival envelope stays refused"
    );
    let mut adaptive = good.clone();
    adaptive.authenticated_shaping = Some(privacy(json!({
        "max_queue_delay_ms": 30000,
        "adaptive_channel": {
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
        }
    })));
    assert!(
        HeldCarriers::from_held(&adaptive, &ca).is_ok(),
        "mean adaptive is an owned schedule"
    );
    assert!(!crate::authorized_stream::sfu_opaque_shaping(
        adaptive.authenticated_shaping.as_ref().unwrap()
    ));
    for (name, objective) in [
        (
            "maximum",
            json!({"kind": "maximum_information", "leakage_cap_millibits": 500, "cost_gap": 1}),
        ),
        (
            "minimax",
            json!({"kind": "minimax_information", "leakage_gap_millibits": 100, "cost_gap": 1, "cap_programs": 8}),
        ),
    ] {
        let mut profile = adaptive.authenticated_shaping.clone().unwrap();
        let channel = profile.adaptive_channel.as_mut().unwrap();
        channel.cost_budget = 32;
        channel.objective = Some(serde_json::from_value(objective).unwrap());
        let mut relay = good.clone();
        relay.authenticated_shaping = Some(profile);
        assert!(
            HeldCarriers::from_held(&relay, &ca).is_ok(),
            "{name} adaptive is an owned schedule"
        );
    }
    let mut liu = good.clone();
    liu.authenticated_shaping = Some(privacy(
        json!({"max_queue_delay_ms": 200000, "liu_channel": {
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
        }}),
    ));
    assert!(
        HeldCarriers::from_held(&liu, &ca).is_ok(),
        "Liu is an owned schedule"
    );
    assert!(!crate::authorized_stream::sfu_opaque_shaping(
        liu.authenticated_shaping.as_ref().unwrap()
    ));
    let mut adaptive_liu = adaptive.authenticated_shaping.unwrap();
    adaptive_liu.liu_channel = liu.authenticated_shaping.unwrap().liu_channel;
    let mut adaptive_liu_relay = good.clone();
    adaptive_liu_relay.authenticated_shaping = Some(adaptive_liu);
    assert!(
        refused(&adaptive_liu_relay),
        "adaptive mixed with Liu stays refused"
    );
    // A held CA the connector cannot use.
    assert!(HeldCarriers::from_held(&good, b"not a certificate").is_err());
}

/// aegis-client's synthetic ECHConfigList (X25519/HKDF-SHA256, AES-128-GCM,
/// a structurally valid public key), one config per `(id, public_name)`.
pub(crate) fn synthetic_list(entries: &[(u8, &str)]) -> Vec<u8> {
    let mut configs = Vec::new();
    for (config_id, public_name) in entries {
        let mut contents = vec![*config_id, 0, 32, 0, 32, 9];
        contents.extend([0; 31]);
        contents.extend([0, 4, 0, 1, 0, 1, 0]);
        contents.push(public_name.len() as u8);
        contents.extend(public_name.as_bytes());
        contents.extend([0, 0]);
        configs.extend([0xfe, 0x0d]);
        configs.extend((contents.len() as u16).to_be_bytes());
        configs.extend(contents);
    }
    let mut list = (configs.len() as u16).to_be_bytes().to_vec();
    list.extend(configs);
    list
}

/// Standard base64 with padding (no dependency of this crate offers it).
pub(crate) fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (index, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if index <= chunk.len() {
                out.push(ALPHABET[((n >> shift) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The handshake error an edge's authenticated ECH rejection carries.
pub(crate) fn rejection(retry: Option<&[u8]>) -> std::io::Error {
    use tokio_rustls::rustls::internal::msgs::{
        codec::{Codec, Reader},
        handshake::EchConfigPayload,
    };
    let configs = retry.map(|list| Vec::<EchConfigPayload>::read(&mut Reader::init(list)).unwrap());
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        tokio_rustls::rustls::Error::PeerIncompatible(
            tokio_rustls::rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(configs),
        ),
    )
}

/// A pool of two CDN edge pins sharing one ECH-pinned TLS name (D1 + D2);
/// the test's own name keeps its rotation apart from every other test's.
fn ech_pool(name: &str, pinned: &[u8]) -> RelaySettings {
    let mut settings = pool(&[("198.51.100.30:443", name), ("198.51.100.31:443", name)]);
    settings.ech_config_list_base64 = Some(base64(pinned));
    settings
}

#[test]
fn the_test_base64_matches_the_standard_alphabet_and_padding() {
    assert_eq!(base64(b""), "");
    assert_eq!(base64(b"f"), "Zg==");
    assert_eq!(base64(b"fo"), "Zm8=");
    assert_eq!(base64(b"foo"), "Zm9v");
    assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    assert_eq!(base64(&[0xfb, 0xff]), "+/8=");
}

#[test]
fn an_admitted_ech_rotation_rebuilds_every_pin_of_its_name_and_a_refused_redial_forgets_it() {
    let ca = outer_ca();
    let pinned = synthetic_list(&[(1, "cloudflare-ech.com")]);
    let settings = ech_pool("rotate.edge.test", &pinned);
    let held = HeldCarriers::from_held(&settings, &ca).unwrap();
    assert!(!held.has_rotation(0) && !held.has_rotation(1));
    let config = |index: usize| held.get(index).unwrap().connector().config_id();
    let preloaded = (config(0), config(1));
    // Not an ECH rejection: judged as before, nothing learned.
    let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
    assert_eq!(held.ech_rejected(0, &reset, &ca), EchRedial::NotEch);
    assert!(!held.has_rotation(0));
    // A rejection without retry configs: fail closed, nothing learned.
    assert_eq!(
        held.ech_rejected(0, &rejection(None), &ca),
        EchRedial::Refused
    );
    assert!(!held.has_rotation(0));
    // Retry configs that keep the pinned public name: admitted, and every
    // pin of that TLS name now dials with them (one redial).
    let rotated = synthetic_list(&[(2, "cloudflare-ech.com")]);
    assert_eq!((config(0), config(1)), preloaded, "nothing rebuilt yet");
    assert_eq!(
        held.ech_rejected(0, &rejection(Some(&rotated)), &ca),
        EchRedial::Redial
    );
    assert!(held.has_rotation(0) && held.has_rotation(1));
    // Both pins of the name now hold a connector built with the rotation.
    let rotated_configs = (config(0), config(1));
    assert!(rotated_configs.0 != preloaded.0 && rotated_configs.1 != preloaded.1);
    // The redial was rejected too: the rotation is forgotten and every pin
    // returns to a connector built from its pinned list.
    held.forget_rotation(0, &ca);
    assert!(!held.has_rotation(0) && !held.has_rotation(1));
    assert!(config(0) != rotated_configs.0 && config(1) != rotated_configs.1);
}

#[test]
fn retry_configs_that_change_the_pinned_public_name_are_refused() {
    let ca = outer_ca();
    let pinned = synthetic_list(&[(1, "cloudflare-ech.com")]);
    let held = HeldCarriers::from_held(&ech_pool("name.edge.test", &pinned), &ca).unwrap();
    let other = synthetic_list(&[(2, "attacker.example")]);
    assert_eq!(
        held.ech_rejected(1, &rejection(Some(&other)), &ca),
        EchRedial::Refused
    );
    assert!(!held.has_rotation(0) && !held.has_rotation(1));
    // An index outside the pool learns nothing.
    let rotated = synthetic_list(&[(2, "cloudflare-ech.com")]);
    assert_eq!(
        held.ech_rejected(7, &rejection(Some(&rotated)), &ca),
        EchRedial::NotEch
    );
    assert!(!held.has_rotation(0));
}

#[test]
fn failed_rotation_rebuild_restores_all_pins_and_forgets_the_cache() {
    let ca = outer_ca();
    let pinned = synthetic_list(&[(1, "cloudflare-ech.com")]);
    let held =
        HeldCarriers::from_held(&ech_pool("failed-rebuild.edge.test", &pinned), &ca).unwrap();
    let initial: Vec<_> = (0..held.len())
        .map(|index| held.get(index).unwrap().connector().config_id())
        .collect();
    let rotated = synthetic_list(&[(2, "cloudflare-ech.com")]);
    // The authenticated retry list is admissible, but the held CA supplied
    // for the rebuild is invalid. No connector generation or rotation may
    // survive this failure.
    assert_eq!(
        held.ech_rejected(0, &rejection(Some(&rotated)), b"invalid CA"),
        EchRedial::Refused
    );
    assert!(!held.has_rotation(0) && !held.has_rotation(1));
    let after: Vec<_> = (0..held.len())
        .map(|index| held.get(index).unwrap().connector().config_id())
        .collect();
    assert_eq!(after, initial);
}

#[test]
fn a_new_pool_remembers_its_cached_generation_and_cannot_erase_a_later_rotation() {
    let ca = outer_ca();
    let pinned = synthetic_list(&[(1, "cloudflare-ech.com")]);
    let settings = ech_pool("competing.edge.test", &pinned);
    let first = HeldCarriers::from_held(&settings, &ca).unwrap();
    let first_retry = synthetic_list(&[(2, "cloudflare-ech.com")]);
    assert_eq!(
        first.ech_rejected(0, &rejection(Some(&first_retry)), &ca),
        EchRedial::Redial
    );
    let second = HeldCarriers::from_held(&settings, &ca).unwrap();
    assert!(second.has_rotation(0));
    let second_loaded: Vec<_> = (0..second.len())
        .map(|index| second.get(index).unwrap().connector().config_id())
        .collect();
    // A different pool learned a newer authenticated generation. The old
    // pool's failed redial must only restore its own pins; it may not erase
    // that newer global generation.
    let newer = synthetic_list(&[(3, "cloudflare-ech.com")]);
    assert_eq!(
        first.ech_rejected(0, &rejection(Some(&newer)), &ca),
        EchRedial::Redial
    );
    second.forget_rotation(0, &ca);
    assert!(aegis_client::ech_policy::has_rotation(
        second.get(0).unwrap().relay()
    ));
    let second_restored: Vec<_> = (0..second.len())
        .map(|index| second.get(index).unwrap().connector().config_id())
        .collect();
    assert_ne!(second_restored, second_loaded);
    first.forget_rotation(0, &ca);
    assert!(!aegis_client::ech_policy::has_rotation(
        first.get(0).unwrap().relay()
    ));
}

#[test]
fn rotation_of_one_tls_name_keeps_a_different_name_connector_immutable() {
    let ca = outer_ca();
    let pinned = synthetic_list(&[(1, "cloudflare-ech.com")]);
    let mut settings = pool(&[
        ("192.0.2.10:443", "direct-name.test"),
        ("198.51.100.30:443", "isolated-edge.test"),
        ("198.51.100.31:443", "isolated-edge.test"),
    ]);
    settings.ech_config_list_base64 = Some(base64(&pinned));
    let held = HeldCarriers::from_held(&settings, &ca).unwrap();
    let direct = held.get(0).unwrap().connector().config_id();
    let edges = [1, 2].map(|index| held.get(index).unwrap().connector().config_id());
    let rotated = synthetic_list(&[(2, "cloudflare-ech.com")]);
    assert_eq!(
        held.ech_rejected(1, &rejection(Some(&rotated)), &ca),
        EchRedial::Redial
    );
    assert_eq!(held.get(0).unwrap().connector().config_id(), direct);
    for index in [1, 2] {
        assert_ne!(
            held.get(index).unwrap().connector().config_id(),
            edges[index - 1]
        );
    }
    held.forget_rotation(1, &ca);
    assert_eq!(held.get(0).unwrap().connector().config_id(), direct);
}

#[test]
fn same_sni_direct_pin_without_ech_survives_fronted_rotation_and_new_pool() {
    use aegis_core::carrier_program::{
        CarrierChannel, CarrierEchScope, CarrierProgramSettings, CarrierRoute,
    };
    let ca = outer_ca();
    let pinned = synthetic_list(&[(1, "cloudflare-ech.com")]);
    let mut settings = pool(&[
        ("192.0.2.40:443", "shared-sni.edge.test"),
        ("198.51.100.40:443", "shared-sni.edge.test"),
        ("198.51.100.41:443", "shared-sni.edge.test"),
    ]);
    settings.ech_config_list_base64 = Some(base64(&pinned));
    settings.carrier_program = Some(CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
            CarrierRoute {
                channel: CarrierChannel::FrontedH2,
                endpoint_index: 1,
            },
            CarrierRoute {
                channel: CarrierChannel::FrontedH2,
                endpoint_index: 2,
            },
        ],
        bridge: None,
        web_response: None,
        ech_scope: Some(CarrierEchScope::FrontedOnly),
        fronted_ech_authority: Some("shared-sni.edge.test".into()),
    });
    let first = HeldCarriers::from_held(&settings, &ca).unwrap();
    assert!(first
        .get(0)
        .unwrap()
        .relay()
        .ech_config_list_base64
        .is_none());
    assert!(first
        .get(1)
        .unwrap()
        .relay()
        .ech_config_list_base64
        .is_some());
    let direct = first.get(0).unwrap().connector().config_id();
    let rotated = synthetic_list(&[(2, "cloudflare-ech.com")]);
    assert_eq!(
        first.ech_rejected(1, &rejection(Some(&rotated)), &ca),
        EchRedial::Redial
    );
    assert_eq!(first.get(0).unwrap().connector().config_id(), direct);
    assert!(first.has_rotation(1) && first.has_rotation(2));
    assert!(!first.has_rotation(0));
    let second = HeldCarriers::from_held(&settings, &ca).unwrap();
    assert!(second.has_rotation(1) && second.has_rotation(2));
    assert!(!second.has_rotation(0));
    let direct_second = second.get(0).unwrap().connector().config_id();
    second.forget_rotation(1, &ca);
    assert_eq!(
        second.get(0).unwrap().connector().config_id(),
        direct_second
    );
    assert!(!second.has_rotation(1));
}

/// The held provider connector against a rustls relay whose outer CA is
/// Ed25519 (as on the live relay) with `leaf` under it.
fn ed25519_ca_relay(
    leaf_algorithm: &'static rcgen::SignatureAlgorithm,
) -> (Vec<u8>, std::sync::Arc<tokio_rustls::rustls::ServerConfig>) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
    use tokio_rustls::rustls;
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = ca.self_signed(&ca_key).unwrap();
    let leaf_key = KeyPair::generate_for(leaf_algorithm).unwrap();
    let leaf = CertificateParams::new(vec!["relay.test".to_string()])
        .unwrap()
        .signed_by(&leaf_key, &ca, &ca_key)
        .unwrap();
    let mut server = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
    )
    .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec()];
    (ca.pem().into_bytes(), std::sync::Arc::new(server))
}

async fn held_handshake(
    leaf_algorithm: &'static rcgen::SignatureAlgorithm,
    backend: RelayTlsBackend,
) -> io::Result<()> {
    let (ca, server) = ed25519_ca_relay(leaf_algorithm);
    let mut settings = pool(&[("192.0.2.10:443", "relay.test")]);
    settings.tls_backend = backend;
    let held = HeldCarriers::from_held(&settings, &ca).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(server);
    let relay = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let _ = acceptor.accept(tcp).await;
    });
    let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
    let result = held
        .primary()
        .connector()
        .connect(
            tokio_rustls::rustls::pki_types::ServerName::try_from("relay.test").unwrap(),
            tcp,
        )
        .await
        .map(|tls| assert_eq!(tls.alpn_protocol(), Some(b"h2".as_slice())));
    relay.await.unwrap();
    result
}

/// The live relay's CA can stay Ed25519: an ECDSA P-256 leaf under it serves
/// the provider's Chrome-class and rustls held connectors alike. An Ed25519
/// leaf is a typed refusal on the Chrome-class connector and still serves
/// rustls (old provider builds).
#[tokio::test]
async fn held_connectors_and_outer_leaf_keys_under_an_ed25519_ca() {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    for backend in [
        RelayTlsBackend::Rustls,
        RelayTlsBackend::ChromeLikeExperimental,
    ] {
        held_handshake(&rcgen::PKCS_ECDSA_P256_SHA256, backend)
            .await
            .unwrap_or_else(|error| panic!("{backend:?}: {error}"));
    }
    held_handshake(&rcgen::PKCS_ED25519, RelayTlsBackend::Rustls)
        .await
        .unwrap();
    let chrome = held_handshake(
        &rcgen::PKCS_ED25519,
        RelayTlsBackend::ChromeLikeExperimental,
    )
    .await;
    if cfg!(feature = "chrome-like-tls") {
        let error = chrome.expect_err("an Ed25519 relay cannot finish a Chrome-class handshake");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            aegis_core::outer_tls_refusal::find(&error),
            Some(
                aegis_core::outer_tls_refusal::RelayOuterKeyNotChromeCompatible::HandshakeFailureBeforeCertificate
            )
        );
    } else {
        chrome.unwrap();
    }
}
