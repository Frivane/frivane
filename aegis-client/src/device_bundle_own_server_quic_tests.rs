//! The own-server profile with enrolled QUIC, as `aegis-provision` writes it.
//!
//! One public address carries both carriers: direct H2 on TCP and enrolled
//! QUIC on UDP, each at `IP:relay_port` with the outer name. QUIC is the
//! first signed route and direct H2 its fallback. The TCP-only profile keeps
//! one endpoint and no program. Both carry the macOS packet section; a server
//! installed before it keeps a profile without it.
use super::*;
use aegis_client::device_bundle_profile::MacosPacketPolicy;
use aegis_client::public_profile_file::profile_digest_bytes;
use aegis_core::carrier_program::CarrierChannel;

/// `aegis_provision::profile::profile_bytes(FullWideTun, 10.97.0.1, 443,
/// 9445, 22, ProfileOffer::current(Quic), ..)`. The provision test checks
/// the same literal.
pub(crate) const OWN_SERVER_QUIC_PROFILE: &str = concat!(
    r#"{"carrier_program":{"routes":[{"channel":"masque_quic","endpoint_index":1},"#,
    r#"{"channel":"direct_h2","endpoint_index":0}]},"#,
    r#""enrollment":{"authority_server":"10.97.0.1:9445","automatic_renewal":true,"#,
    r#""inner_server_name":"enroll.own.aegis.invalid","outer_server_name":"relay.own.aegis.invalid","#,
    r#""protocol":"aegis-enrollment-v1","renewal_policy":"same-key-v1"},"#,
    r#""inner_server_name":"inner.own.aegis.invalid","#,
    r#""macos_packet":{"dns_servers":["198.19.255.2","fd00:ae61::2"],"dns_upstream":"9.9.9.9:53","#,
    r#""idle_ms":120000,"max_flows":256,"mtu":1280},"#,
    r#""outer_server_name":"relay.own.aegis.invalid","#,
    r#""product_mode":"full-wide-tun","relay_endpoints":["#,
    r#"{"server":"10.97.0.1:443","server_name":"relay.own.aegis.invalid"},"#,
    r#"{"server":"10.97.0.1:443","server_name":"relay.own.aegis.invalid"}],"#,
    r#""relay_server":"10.97.0.1:443","schema":"aegis_device_bundle_v4","udp":true}"#
);

/// The same server with `--carriers tcp-only`: one endpoint, no program.
pub(crate) const OWN_SERVER_TCP_PROFILE: &str = concat!(
    r#"{"enrollment":{"authority_server":"10.97.0.1:9445","automatic_renewal":true,"#,
    r#""inner_server_name":"enroll.own.aegis.invalid","outer_server_name":"relay.own.aegis.invalid","#,
    r#""protocol":"aegis-enrollment-v1","renewal_policy":"same-key-v1"},"#,
    r#""inner_server_name":"inner.own.aegis.invalid","#,
    r#""macos_packet":{"dns_servers":["198.19.255.2","fd00:ae61::2"],"dns_upstream":"9.9.9.9:53","#,
    r#""idle_ms":120000,"max_flows":256,"mtu":1280},"#,
    r#""outer_server_name":"relay.own.aegis.invalid","#,
    r#""product_mode":"full-wide-tun","relay_endpoints":["#,
    r#"{"server":"10.97.0.1:443","server_name":"relay.own.aegis.invalid"}],"#,
    r#""relay_server":"10.97.0.1:443","schema":"aegis_device_bundle_v4","udp":true}"#
);

/// A TCP-only server installed before the macOS packet section; an update
/// without a carrier choice keeps these bytes.
pub(crate) const LEGACY_TCP_PROFILE: &str = concat!(
    r#"{"enrollment":{"authority_server":"10.97.0.1:9445","automatic_renewal":true,"#,
    r#""inner_server_name":"enroll.own.aegis.invalid","outer_server_name":"relay.own.aegis.invalid","#,
    r#""protocol":"aegis-enrollment-v1","renewal_policy":"same-key-v1"},"#,
    r#""inner_server_name":"inner.own.aegis.invalid","outer_server_name":"relay.own.aegis.invalid","#,
    r#""product_mode":"full-wide-tun","relay_endpoints":["#,
    r#"{"server":"10.97.0.1:443","server_name":"relay.own.aegis.invalid"}],"#,
    r#""relay_server":"10.97.0.1:443","schema":"aegis_device_bundle_v4","udp":true}"#
);

/// The macOS packet section of both own-server carrier choices, as the
/// network extension reads it, and a Linux client still renders them.
#[test]
fn own_server_profiles_carry_the_macos_packet_section_on_both_carriers() {
    let expected = MacosPacketPolicy {
        mtu: 1280,
        dns_servers: vec![
            "198.19.255.2".parse().unwrap(),
            "fd00:ae61::2".parse().unwrap(),
        ],
        dns_upstream: "9.9.9.9:53".parse().unwrap(),
        max_flows: 256,
        idle_ms: 120_000,
    };
    for text in [OWN_SERVER_QUIC_PROFILE, OWN_SERVER_TCP_PROFILE] {
        let profile = validate_profile(text.as_bytes()).unwrap();
        assert_eq!(profile.mode().unwrap(), WideProductMode::FullWideTun);
        assert!(profile.udp);
        let packet = profile.macos_packet.as_ref().unwrap();
        assert_eq!(packet, &expected);
        packet.validate().unwrap();
        let rendered = policy_settings_with_overlay(
            &profile,
            Path::new("/var/lib/aegis-identity/client"),
            Path::new("/etc/aegis/client"),
            false,
        )
        .unwrap();
        assert_eq!(rendered.relay.server, "10.97.0.1:443");
        rendered.relay.validate_inner_tls_transport().unwrap();
    }
    // A server from before the section still parses and renders; it gives a
    // Mac no packet worker.
    let legacy = validate_profile(LEGACY_TCP_PROFILE.as_bytes()).unwrap();
    assert!(legacy.macos_packet.is_none());
    let members = |profile: &str| {
        [
            profile.as_bytes().to_vec(),
            b"outer".to_vec(),
            b"inner".to_vec(),
            b"device".to_vec(),
        ]
    };
    assert_ne!(
        profile_digest_bytes(&members(LEGACY_TCP_PROFILE)),
        profile_digest_bytes(&members(OWN_SERVER_TCP_PROFILE))
    );
}

#[test]
fn own_server_quic_profile_admits_quic_first_and_direct_h2_on_one_socket() {
    let profile = validate_profile(OWN_SERVER_QUIC_PROFILE.as_bytes()).unwrap();
    assert_eq!(profile.mode().unwrap(), WideProductMode::FullWideTun);
    let program = profile.carrier_program.as_ref().unwrap();
    assert_eq!(
        program
            .routes
            .iter()
            .map(|route| (route.channel, route.endpoint_index))
            .collect::<Vec<_>>(),
        [
            (CarrierChannel::MasqueQuic, 1),
            (CarrierChannel::DirectH2, 0)
        ]
    );
    // Two endpoints, one ordered failover: QUIC, then direct H2.
    assert!(profile.effective_carrier_failover().is_some());
    let identity = Path::new("/var/lib/aegis-identity/client");
    let config = Path::new("/etc/aegis/client");
    let rendered = policy_settings_with_overlay(&profile, identity, config, false).unwrap();
    assert_eq!(rendered.relay.carrier_program.as_ref(), Some(program));
    assert_eq!(rendered.relay.endpoints.len(), 2);
    assert_eq!(rendered.relay.server, "10.97.0.1:443");
    let order = aegis_client::relay_endpoint_policy::effective_relay_endpoints(&rendered.relay);
    assert_eq!(
        order
            .iter()
            .map(|endpoint| (endpoint.channel, endpoint.id.0, endpoint.server.as_str()))
            .collect::<Vec<_>>(),
        [
            (Some(CarrierChannel::MasqueQuic), 1, "10.97.0.1:443"),
            (Some(CarrierChannel::DirectH2), 0, "10.97.0.1:443"),
        ]
    );
    // Enrolled QUIC uses the Chrome-class outer stack where the build has it.
    assert_eq!(
        rendered.relay.tls_backend,
        aegis_core::RelayTlsBackend::ChromeLikeExperimental
    );
    rendered.relay.validate_inner_tls_transport().unwrap();
}

#[test]
fn own_server_tcp_only_profile_keeps_the_old_shape() {
    for text in [OWN_SERVER_TCP_PROFILE, LEGACY_TCP_PROFILE] {
        tcp_only_shape(text);
    }
}

#[test]
fn own_server_random_certificate_names_are_data_not_client_constants() {
    let outer = "0123456789abcdef0123456789abcdef.invalid";
    let inner = "1123456789abcdef0123456789abcdef.invalid";
    let enroll = "2123456789abcdef0123456789abcdef.invalid";
    for template in [OWN_SERVER_TCP_PROFILE, OWN_SERVER_QUIC_PROFILE] {
        let text = template
            .replace("relay.own.aegis.invalid", outer)
            .replace("inner.own.aegis.invalid", inner)
            .replace("enroll.own.aegis.invalid", enroll);
        let profile = validate_profile(text.as_bytes()).unwrap();
        assert_eq!(profile.outer_server_name, outer);
        assert_eq!(profile.inner_server_name, inner);
        let rendered = policy_settings_with_overlay(
            &profile,
            Path::new("/var/lib/aegis-identity/client"),
            Path::new("/etc/aegis/client"),
            false,
        )
        .unwrap();
        assert_eq!(rendered.relay.server_name, outer);
        for endpoint in &rendered.relay.endpoints {
            assert_eq!(endpoint.server_name, outer);
        }
        rendered.relay.validate_inner_tls_transport().unwrap();
    }
}

fn tcp_only_shape(text: &str) {
    let profile = validate_profile(text.as_bytes()).unwrap();
    assert!(profile.carrier_program.is_none());
    assert_eq!(profile.relay_endpoints.as_ref().unwrap().len(), 1);
    assert!(profile.effective_carrier_failover().is_none());
    let rendered = policy_settings_with_overlay(
        &profile,
        Path::new("/var/lib/aegis-identity/client"),
        Path::new("/etc/aegis/client"),
        false,
    )
    .unwrap();
    assert!(rendered.relay.carrier_program.is_none());
}

#[test]
fn own_server_quic_twin_must_be_the_quic_route() {
    // Refused while parsing the public profile, or parsed and then refused
    // while rendering the device policy.
    let refused =
        |value: &serde_json::Value| match validate_profile(&serde_json::to_vec(value).unwrap()) {
            Err(_) => true,
            Ok(profile) => policy_settings_with_overlay(
                &profile,
                Path::new("/var/lib/aegis-identity/client"),
                Path::new("/etc/aegis/client"),
                false,
            )
            .is_err(),
        };
    let signed: serde_json::Value = serde_json::from_str(OWN_SERVER_QUIC_PROFILE).unwrap();
    assert!(!refused(&signed));
    // The same pair of endpoints without the program is two TCP pins on one
    // socket, and a TCP route in place of QUIC is too.
    let mut bare = signed.clone();
    bare.as_object_mut().unwrap().remove("carrier_program");
    assert!(refused(&bare));
    let mut ws_first = signed.clone();
    ws_first["carrier_program"]["routes"][0]["channel"] = "https_ws".into();
    assert!(refused(&ws_first));
    let mut swapped = signed;
    swapped["carrier_program"]["routes"][1]["channel"] = "masque_quic".into();
    assert!(refused(&swapped));
}

#[cfg(target_os = "linux")]
#[test]
fn own_server_quic_bundle_renders_through_the_cli_path() {
    let bundle = tests::fixture();
    fs::write(bundle.path().join("bundle.json"), OWN_SERVER_QUIC_PROFILE).unwrap();
    let identity = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    for (source, destination) in [("outer-ca.pem", "ca.pem"), ("inner-ca.pem", "inner-ca.pem")] {
        fs::copy(bundle.path().join(source), config.path().join(destination)).unwrap();
    }
    fs::copy(
        bundle.path().join("device-ca.pem"),
        identity.path().join("device-ca.pem"),
    )
    .unwrap();
    let output = config.path().join("client.toml");
    render(&BundleRenderArgs {
        bundle_dir: bundle.path().to_owned(),
        identity_dir: identity.path().to_owned(),
        config_dir: config.path().to_owned(),
        output: output.clone(),
        relay_geneva_request: None,
        relay_geneva_request_sha256: None,
        relay_geneva_profile_manifest: None,
        relay_geneva_profile_sha256: None,
        validate_only: false,
    })
    .unwrap();
    let managed: aegis_core::Settings =
        toml::from_str(&fs::read_to_string(&output).unwrap()).unwrap();
    assert_eq!(managed.relay.endpoints.len(), 2);
    assert_eq!(
        managed
            .relay
            .carrier_program
            .as_ref()
            .unwrap()
            .ordered_indices()
            .collect::<Vec<_>>(),
        [1, 0]
    );
    managed.relay.validate_inner_tls_transport().unwrap();
}
