#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_post_auth_key_keeps_the_admission_timeout() {
        let limits: ServerLimits = toml::from_str("").unwrap();
        assert!(
            limits.post_auth_idle_ms.is_none(),
            "a missing post_auth_idle_ms must stay unset"
        );
        assert_eq!(
            limits.effective_post_auth_idle_ms(),
            limits.read_timeout_ms,
            "a missing post_auth_idle_ms must not move a live relay off its admission timeout"
        );
    }

    #[test]
    fn an_explicit_hold_must_cover_the_client_window_plus_margin() {
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let short: ServerConfig = toml::from_str(&format!(
            "listen = '127.0.0.1:8443'\ncert = 'cert.pem'\nkey = 'key.pem'\n\
             auth_token = '{token}'\n[limits]\npost_auth_idle_ms = 60000\n"
        ))
        .unwrap();
        let error = short
            .validate_auth_tokens()
            .expect_err("60s does not cover a 120s client window plus 30s");
        let text = error.to_string();
        assert!(
            text.contains("client window"),
            "expected the margin check, got {text}"
        );
        let long: ServerConfig = toml::from_str(&format!(
            "listen = '127.0.0.1:8443'\ncert = 'cert.pem'\nkey = 'key.pem'\n\
             auth_token = '{token}'\n[limits]\npost_auth_idle_ms = 150000\n"
        ))
        .unwrap();
        long.validate_auth_tokens()
            .expect("150000 ms covers the 120s client window plus 30s");
    }

    #[test]
    fn post_auth_margin_holds_for_a_short_window() {
        let margin = aegis_core::config_types::CARRIER_IDLE_MARGIN_MS;
        assert!(!post_auth_covers_client_idle(2_000, 2_000));
        assert!(!post_auth_covers_client_idle(2_000 + margin - 1, 2_000));
        assert!(post_auth_covers_client_idle(2_000 + margin, 2_000));
        assert!(post_auth_covers_client_idle(
            aegis_core::config_types::POST_AUTH_IDLE_MS,
            aegis_core::config_types::DIRECT_CARRIER_IDLE_MS
        ));
    }

    #[test]
    fn rejects_unknown_server_config_keys() {
        let error = toml::from_str::<ServerConfig>(
            r#"
listen = "127.0.0.1:8443"
cert = "cert.pem"
key = "key.pem"
auth_token = "token"

[transport]
grpc_paht = "/typo"
"#,
        )
        .expect_err("unknown server config key must not be silently ignored");
        assert!(error.to_string().contains("unknown field `grpc_paht`"));
    }

    #[test]
    fn owner_macos_test_relay_capacity_preserves_handshake_budget() {
        // The committed fixture is a template: the deployed relay address is
        // local configuration, never a source literal (fleet scrub).
        const PLACEHOLDER: &str = "${AEGIS_FLEET_RELAY_1_HOST}";
        let template = include_str!("../../scripts/qa/macos-relay-20261022-server.toml");
        let raw: toml::Value = toml::from_str(template).unwrap();
        assert_eq!(
            raw["listen"].as_str().unwrap(),
            "${AEGIS_FLEET_RELAY_1_HOST}:443"
        );
        assert_eq!(template.matches(PLACEHOLDER).count(), 1);
        // Rendered with an RFC 5737 documentation address, the typed config
        // must keep the exact non-local :443 listen.
        let fixture = template.replace(PLACEHOLDER, "203.0.113.211");
        let cfg: ServerConfig = toml::from_str(&fixture).unwrap();
        cfg.validate_auth_tokens().unwrap();
        let rendered: toml::Value = toml::from_str(&fixture).unwrap();
        let listen = rendered["listen"].as_str().unwrap();
        assert_eq!(cfg.listen, listen);
        let address: std::net::SocketAddr = listen.parse().unwrap();
        assert_eq!(address.port(), 443);
        assert!(!address.ip().is_loopback() && !address.ip().is_unspecified());
        assert_eq!(cfg.transport.h2_max_concurrent_streams, 128);
        let limits = &cfg.transport.inner_tls.as_ref().unwrap().admission;
        assert_eq!(limits.max_sessions_per_peer, 1024);
        assert_eq!(limits.max_sessions, 4096);
        assert_eq!(limits.max_handshakes_per_peer, 16);
        assert_eq!(limits.max_handshakes, 128);
    }

    #[test]
    fn outer_h2_stream_limit_defaults_overrides_and_refuses_invalid_bounds() {
        assert_eq!(TransportConfig::default().h2_max_concurrent_streams, 32);
        let base = format!(
            r#"listen = "127.0.0.1:8443"
cert = "cert.pem"
key = "key.pem"
auth_token = "{}"
"#,
            "abcd".repeat(16)
        );
        for (maximum, valid) in [
            (0, false),
            (1, true),
            (128, true),
            (1024, true),
            (1025, false),
        ] {
            let cfg: ServerConfig = toml::from_str(&format!(
                "{base}\n[transport]\nh2_max_concurrent_streams = {maximum}\n"
            ))
            .unwrap();
            assert_eq!(cfg.transport.h2_max_concurrent_streams, maximum);
            let validation = cfg.validate_auth_tokens();
            assert_eq!(validation.is_ok(), valid, "{validation:?}");
        }
    }

    #[test]
    fn send_queue_budget_is_shared_by_clones_and_refuses_invalid_bounds() {
        let cfg = TransportConfig::default();
        assert_eq!(
            cfg.send_queue_bytes,
            crate::send_queue::DEFAULT_SEND_QUEUE_BYTES as u64
        );
        let cloned = cfg.clone();
        assert!(std::sync::Arc::ptr_eq(
            &cfg.send_queue(),
            &cloned.send_queue()
        ));
        assert_eq!(
            cfg.send_queue().limit(),
            crate::send_queue::DEFAULT_SEND_QUEUE_BYTES
        );
        let base = format!(
            r#"listen = "127.0.0.1:8443"
cert = "cert.pem"
key = "key.pem"
auth_token = "{}"
"#,
            "abcd".repeat(16)
        );
        for (bytes, valid) in [
            (64 * 1024u64 - 1, false),
            (64 * 1024u64, true),
            (256 * 1024 * 1024u64, true),
            (8 * 1024 * 1024 * 1024u64, true),
            (8 * 1024 * 1024 * 1024u64 + 1, false),
        ] {
            let parsed: ServerConfig = toml::from_str(&format!(
                "{base}\n[transport]\nsend_queue_bytes = {bytes}\n"
            ))
            .unwrap();
            assert_eq!(parsed.transport.send_queue_bytes, bytes);
            let validation = parsed.validate_auth_tokens();
            assert_eq!(validation.is_ok(), valid, "{bytes}: {validation:?}");
        }
    }

    #[test]
    fn operational_logging_is_private_by_default_and_explicitly_opted_in() {
        let base = r#"
listen = "127.0.0.1:8443"
cert = "cert.pem"
key = "key.pem"
auth_token = "token"
"#;
        let default_cfg: ServerConfig = toml::from_str(base).unwrap();
        assert!(!default_cfg.logging.include_sensitive_context);

        let opted_in: ServerConfig = toml::from_str(&format!(
            "{base}\n[logging]\ninclude_sensitive_context = true\n"
        ))
        .unwrap();
        assert!(opted_in.logging.include_sensitive_context);
    }

    #[test]
    fn https_bridge_configuration_refuses_legacy_and_fallback_bypass() {
        let root = std::env::temp_dir();
        let mut cfg: ServerConfig = toml::from_str(&format!(
            r#"
listen = "127.0.0.1:8443"
cert = "outer.pem"
key = "outer.key"
[transport]
quic_required = false
[transport.inner_tls]
cert = "inner.pem"
key = "inner.key"
client_ca = "ca.pem"
allowed_client_sha256 = ["{}"]
"#,
            "ab".repeat(32)
        ))
        .unwrap();
        cfg.transport.https_bridge = Some(aegis_core::https_bridge::ServerSettings {
            carrier: aegis_core::https_bridge::ClientSettings {
                authority: "bridge.test".into(),
                path: "/private/stream".into(),
                enrollment_path: "/private/enroll".into(),
                credential_file: root.join("bridge-key"),
            },
            site_html: "<!doctype html><title>Public site</title>".into(),
        });
        assert!(cfg.validate_auth_tokens().is_ok());
        let mut bypass = cfg.clone();
        bypass.transport.inner_tls = None;
        assert!(bypass.validate_auth_tokens().is_err());
        let mut bypass = cfg.clone();
        bypass.auth_token = "ab".repeat(32);
        assert!(bypass.validate_auth_tokens().is_err());
        let mut bypass = cfg.clone();
        bypass.transport.quic_required = true;
        assert!(bypass.validate_auth_tokens().is_err());
        let mut bypass = cfg.clone();
        bypass.transport.quic_listen = Some("127.0.0.1:8443".into());
        assert!(bypass.validate_auth_tokens().is_err());
        let mut bypass = cfg.clone();
        bypass.fallback = "proxy:127.0.0.1:80".into();
        assert!(bypass.validate_auth_tokens().is_err());
        let mut bypass = cfg;
        bypass.bundle_endpoint.enabled = true;
        assert!(bypass.validate_auth_tokens().is_err());
    }

    #[test]
    fn secure_websocket_uses_only_fixed_device_path_and_exclusive_identity() {
        let mut cfg: ServerConfig = toml::from_str(&format!(
            r#"
listen = "127.0.0.1:8443"
cert = "outer.pem"
key = "outer.key"
[transport]
secure_websocket_path = "/v2/device/ws"
[transport.inner_tls]
cert = "inner.pem"
key = "inner.key"
client_ca = "ca.pem"
allowed_client_sha256 = ["{}"]
"#,
            "ab".repeat(32)
        ))
        .unwrap();
        assert!(cfg.validate_auth_tokens().is_ok());
        cfg.transport.secure_websocket_path = Some(cfg.transport.websocket_path.clone());
        assert!(cfg.validate_auth_tokens().is_err());
        cfg.transport.secure_websocket_path = Some("/other".into());
        assert!(cfg.validate_auth_tokens().is_err());
        cfg.transport.secure_websocket_path =
            Some(aegis_core::carrier_program::SECURE_WS_PATH.into());
        cfg.auth_token = "legacy-token".into();
        assert!(cfg.validate_auth_tokens().is_err());
        cfg.auth_token.clear();
        cfg.transport.inner_tls = None;
        assert!(cfg.validate_auth_tokens().is_err());
    }

    #[test]
    fn enrolled_quic_requires_fixed_path_and_exclusive_device_identity() {
        let mut cfg: ServerConfig = toml::from_str(&format!(
            r#"
listen = "127.0.0.1:8443"
cert = "outer.pem"
key = "outer.key"
[transport]
secure_quic_authority = "device.aegis.invalid:443"
[transport.inner_tls]
cert = "inner.pem"
key = "inner.key"
client_ca = "ca.pem"
allowed_client_sha256 = ["{}"]
"#,
            "ab".repeat(32)
        ))
        .unwrap();
        cfg.validate_auth_tokens().unwrap();
        cfg.transport.secure_quic_authority = Some("/masque/v1/udp".into());
        assert!(cfg.validate_auth_tokens().is_err());
        cfg.transport.secure_quic_authority =
            Some(aegis_core::carrier_program::SECURE_QUIC_AUTHORITY.into());
        cfg.auth_token = "legacy-token".into();
        assert!(cfg.validate_auth_tokens().is_err());
        cfg.auth_token.clear();
        cfg.transport.inner_tls = None;
        assert!(cfg.validate_auth_tokens().is_err());
    }

    /// The own-server QUIC profile: optional enrolled QUIC on a named public
    /// UDP socket, so a taken port degrades the relay instead of stopping it.
    #[test]
    fn enrolled_quic_may_be_optional_only_on_an_explicit_udp_socket() {
        let mut cfg: ServerConfig = toml::from_str(&format!(
            r#"
listen = "0.0.0.0:443"
cert = "outer.pem"
key = "outer.key"
auth_token = ""
fallback = "close"
[transport]
quic_required = false
quic_listen = "0.0.0.0:443"
secure_quic_authority = "device.aegis.invalid:443"
[transport.inner_tls]
cert = "inner.pem"
key = "inner.key"
client_ca = "ca.pem"
allowed_client_sha256 = ["{}"]
"#,
            "ab".repeat(32)
        ))
        .unwrap();
        cfg.validate_auth_tokens().unwrap();
        // Optional enrolled QUIC must name its socket; the defaulted TCP
        // address is refused as before.
        cfg.transport.quic_listen = None;
        assert!(cfg.validate_auth_tokens().is_err());
        cfg.transport.quic_required = true;
        cfg.validate_auth_tokens().unwrap();
        // Every other enrolled-QUIC refusal still holds while optional.
        cfg.transport.quic_required = false;
        cfg.transport.quic_listen = Some("0.0.0.0:443".into());
        cfg.auth_token = "legacy-token".into();
        assert!(cfg.validate_auth_tokens().is_err());
        cfg.auth_token.clear();
        cfg.transport.secure_quic_authority = Some("/masque/v1/udp".into());
        assert!(cfg.validate_auth_tokens().is_err());
    }
}

#[cfg(test)]
#[test]
fn explicit_server_research_requires_nondefault_feature() {
    for suffix in [
        "[research]\n",
        "[research.export]\npath = '/private/shaping.jsonl'\nworks = ['bit_traps']\nmax_bytes = 65536\n",
        "[transport.research_export]\npath = '/private/privacy.jsonl'\nworks = ['minimum_entropy_coupling']\nmax_bytes = 65536\n",
    ] {
        let document =
            format!("listen = '127.0.0.1:443'\ncert = 'cert.pem'\nkey = 'key.pem'\n{suffix}");
        let result = toml::from_str::<ServerConfig>(&document);
        if cfg!(feature = "research-export") {
            assert!(result.is_ok(), "{result:?}");
        } else {
            assert!(result.unwrap_err().to_string().contains("research-export"));
        }
    }
}

#[test]
fn first_hop_peers_are_optional_validated_and_distinct_from_trusted_proxies() {
    let parse = |text: &str| toml::from_str::<RateLimitConfig>(text);
    assert!(parse("").unwrap().first_hop_peers.is_empty());
    let config = parse("first_hop_peers = [\"198.51.100.7\", \"2001:db8::7\"]").unwrap();
    assert_eq!(config.first_hop_peers.len(), 2);
    // A range is not one first hop.
    assert!(parse("first_hop_peers = [\"198.51.100.0/24\"]").is_err());
}
