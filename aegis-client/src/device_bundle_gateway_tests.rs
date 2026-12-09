#[cfg(all(test, target_os = "linux"))]
mod signed_gateway_capability_tests {
    use super::*;
    use serde_json::{json, Value};

    fn profile() -> Value {
        json!({
            "schema": "aegis_device_bundle_v5",
            "product_mode": "gateway-lan",
            "relay_server": "198.51.100.10:443",
            "outer_server_name": "relay.test",
            "inner_server_name": "inner.test",
            "udp": true,
            "enrollment": {
                "protocol": "aegis-enrollment-v1",
                "authority_server": "198.51.100.11:443",
                "outer_server_name": "authority.test",
                "inner_server_name": "issuer.test",
                "automatic_renewal": true,
                "renewal_policy": "same-key-v1"
            },
            "gateway_capability": {
                "schema": "aegis_lan_gateway_capability_v1",
                "scope_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "listen_port": 15080,
                "ip_families": ["ipv4"],
                "tcp_transport": "grpc_stream_inner_tls",
                "udp_transport": "grpc_datagram_inner_tls",
                "dns_udp_transport": "grpc_datagram_inner_tls",
                "dns_tcp_transport": "grpc_stream_inner_tls",
                "ipv6_policy": "deny"
            }
        })
    }

    #[test]
    fn issuer_pinned_gateway_mode_has_exact_linux_ingress() {
        let parsed = validate_profile(&serde_json::to_vec(&profile()).unwrap()).unwrap();
        assert_eq!(parsed.mode().unwrap(), WideProductMode::GatewayLan);
        let settings = policy_settings_with_overlay(
            &parsed,
            Path::new("/var/lib/aegis-identity/client"),
            Path::new("/etc/aegis/client"),
            false,
        )
        .unwrap();
        assert_eq!(
            settings.ingress.wide.platform_backend,
            aegis_core::WidePlatformBackend::LinuxTproxy
        );
        assert!(settings.ingress.wide.capture_dns);
        assert!(!settings.ingress.wide.ipv6_tun_carried);
        let capability = parsed.gateway_capability.as_ref().unwrap();
        let mut weakened = settings.clone();
        weakened.ingress.wide.capture_dns = false;
        assert!(aegis_core::wide_product::validate_gateway_device_settings(
            capability, parsed.udp, &weakened
        )
        .is_err());
        weakened = settings.clone();
        weakened.relay.udp_transport_priority = Some(Vec::new());
        assert!(aegis_core::wide_product::validate_gateway_device_settings(
            capability, parsed.udp, &weakened
        )
        .is_err());
        assert!(aegis_core::wide_product::resolve_inner_tls_device_profile(
            WideProductMode::GatewayLan,
            true
        )
        .is_err());
    }

    #[test]
    fn gateway_profile_refuses_every_v4_carrier_option() {
        let bytes = serde_json::to_vec(&profile()).unwrap();
        let base = validate_profile(&bytes).unwrap();
        assert_eq!(base.mode().unwrap(), WideProductMode::GatewayLan);
        type SetOption = Box<dyn Fn(&mut PublicProfile)>;
        let options: [(&str, SetOption); 7] = [
            (
                "carrier_program",
                Box::new(|p| {
                    p.carrier_program = Some(
                        serde_json::from_value(
                            json!({"routes": [{"channel": "direct_h2", "endpoint_index": 0}]}),
                        )
                        .unwrap(),
                    )
                }),
            ),
            (
                "endpoint_bandit",
                Box::new(|p| {
                    p.endpoint_bandit = Some(
                        serde_json::from_value(json!({
                            "algorithm": {"algorithm": "sliding_window", "rounds": 16, "xi": 1.0},
                            "max_profiles": 16, "max_contexts_per_profile": 16,
                            "pre_auth_block_ms": 1000}))
                        .unwrap(),
                    )
                }),
            ),
            (
                "ech_config_list",
                Box::new(|p| p.ech_config_list = Some("AAAA".into())),
            ),
            (
                "authenticated_shaping",
                Box::new(|p| {
                    p.authenticated_shaping = Some(
                        serde_json::from_value(json!({"payload_bytes": 1024, "cadence_ms": 10,
                            "buffer_bytes": 4096, "max_wire_bytes": 8388608,
                            "io_timeout_ms": 1000, "session_timeout_ms": 10000,
                            "max_queue_delay_ms": 10000}))
                        .unwrap(),
                    )
                }),
            ),
            (
                "privacy_plan",
                Box::new(|p| {
                    p.privacy_plan = Some(
                        serde_json::from_value(json!({"packet_modifiers": ["constant_cadence"],
                            "framing_budget": {"max_payload_bytes": 1024,
                                "max_buffer_bytes": 4096,
                                "max_wire_bytes_per_direction": 8388608,
                                "max_session_ms": 10000, "max_queue_delay_ms": 10000}}))
                        .unwrap(),
                    )
                }),
            ),
            (
                "recent_routes",
                Box::new(|p| {
                    p.recent_routes = Some(
                        serde_json::from_value(json!({"window_ms": 60000,
                            "max_observations": 256, "diversity_penalty": 0.25,
                            "paper_algorithm": {"algorithm": "sliding_window",
                                "rounds": 16, "xi": 1.0}}))
                        .unwrap(),
                    )
                }),
            ),
            (
                "carrier_failover",
                Box::new(|p| p.carrier_failover = Some(Default::default())),
            ),
        ];
        for (name, set) in options {
            let mut changed = validate_profile(&bytes).unwrap();
            set(&mut changed);
            assert!(
                changed.mode().is_err(),
                "{name} was admitted in a v5 gateway profile"
            );
        }
    }

    #[test]
    fn old_profiles_and_incomplete_gateway_legs_refuse() {
        let mut value = profile();
        for (key, replacement) in [
            ("dns_udp_transport", json!("native")),
            ("ipv6_policy", json!("native")),
            ("ip_families", json!(["ipv4", "ipv6"])),
            ("scope_sha256", json!("not-a-digest")),
        ] {
            let old = value["gateway_capability"][key].clone();
            value["gateway_capability"][key] = replacement;
            assert!(validate_profile(&serde_json::to_vec(&value).unwrap()).is_err());
            value["gateway_capability"][key] = old;
        }
        value["relay_server"] = json!("relay.test:443");
        assert!(validate_profile(&serde_json::to_vec(&value).unwrap()).is_err());
        value["relay_server"] = json!("198.51.100.10:443");
        value["schema"] = json!("aegis_device_bundle_v4");
        value["product_mode"] = json!("full-wide-tun");
        assert!(validate_profile(&serde_json::to_vec(&value).unwrap()).is_err());
        value["gateway_capability"] = Value::Null;
        assert!(validate_profile(&serde_json::to_vec(&value).unwrap()).is_err());
    }
}
