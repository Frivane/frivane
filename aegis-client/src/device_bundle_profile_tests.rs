#[cfg(test)]
mod carrier_failover_profile_tests {
    use super::*;
    use crate::public_profile_file::CARRIER_IDLE_FILE;
    use aegis_core::brain::carrier_failover::CarrierFailoverSettings;
    use serde_json::{json, Value};

    fn profile(endpoints: usize) -> Value {
        let pool: Vec<Value> = [
            ("198.51.100.10:443", "relay.test"),
            ("203.0.113.20:443", "edge.test"),
            ("203.0.113.21:443", "edge.test"),
        ]
        .iter()
        .take(endpoints)
        .map(|(server, name)| json!({"server": server, "server_name": name}))
        .collect();
        json!({
            "schema": "aegis_device_bundle_v4",
            "relay_server": "198.51.100.10:443",
            "outer_server_name": "relay.test",
            "inner_server_name": "inner.test",
            "relay_endpoints": pool,
            "udp": true,
            "product_mode": "full-wide-tun",
            "enrollment": {
                "protocol": "aegis-enrollment-v1",
                "authority_server": "198.51.100.10:9445",
                "outer_server_name": "relay.test",
                "inner_server_name": "enroll.test",
                "automatic_renewal": true,
                "renewal_policy": "same-key-v1"
            }
        })
    }

    fn rendered(value: &Value) -> Result<aegis_core::Settings> {
        let profile = validate_profile(&serde_json::to_vec(value).unwrap())?;
        policy_settings_with_overlay(
            &profile,
            Path::new("/var/lib/aegis-identity/client"),
            Path::new("/etc/aegis/client"),
            false,
        )
    }

    #[test]
    fn signed_carrier_idle_reaches_the_relay_settings() {
        let value = profile(1);
        let bytes = serde_json::to_vec(&value).unwrap();
        let mut parsed = validate_profile(&bytes).unwrap();
        assert!(parsed.carrier_idle_ms.is_none());
        apply_carrier_idle_extension(&mut parsed, br#"{"carrier_idle_ms":120000}"#).unwrap();
        let settings = policy_settings_with_overlay(
            &parsed,
            Path::new("/var/lib/aegis-identity/client"),
            Path::new("/etc/aegis/client"),
            false,
        )
        .unwrap();
        assert_eq!(settings.relay.carrier_idle_ms, Some(120_000));
        let stored = serde_json::to_string(&parsed).unwrap();
        assert!(
            !stored.contains("carrier_idle"),
            "the extension stays out of bundle.json"
        );
    }

    /// `PublicProfile` denies unknown fields. main, round12 and iOS do not
    /// know `carrier_idle_ms`, so the shared bundle.json must not carry it.
    #[test]
    fn the_shared_bundle_rejects_carrier_idle_ms() {
        let mut value = profile(1);
        value["carrier_idle_ms"] = json!(120_000);
        assert!(
            validate_profile(&serde_json::to_vec(&value).unwrap()).is_err(),
            "carrier_idle_ms in bundle.json is not safe for other clients"
        );
    }

    #[test]
    fn carrier_idle_outside_fifteen_seconds_to_five_minutes_is_refused() {
        let mut parsed = validate_profile(&serde_json::to_vec(&profile(1)).unwrap()).unwrap();
        for idle in [0u64, 14_999, 120_001, 300_000] {
            let bytes = serde_json::to_vec(&json!({"carrier_idle_ms": idle})).unwrap();
            assert!(
                apply_carrier_idle_extension(&mut parsed, &bytes).is_err(),
                "{idle}"
            );
        }
        assert!(apply_carrier_idle_extension(&mut parsed, br#"{"carrier_idle_ms":null}"#).is_err());
        apply_carrier_idle_extension(&mut parsed, br#"{"carrier_idle_ms":90000}"#).unwrap();
        assert_eq!(parsed.carrier_idle_ms, Some(90_000));
    }

    #[test]
    fn carrier_idle_file_is_optional_and_other_names_are_not() {
        let member = |name: &str| std::ffi::OsString::from(name);
        let four: Vec<_> = MEMBERS.iter().copied().map(member).collect();
        assert!(accepted_bundle_names(&four));
        let mut with_idle = four.clone();
        with_idle.push(member(CARRIER_IDLE_FILE));
        assert!(
            !accepted_bundle_names(&with_idle),
            "carrier-idle.json is unsigned and is not delivered with the bundle"
        );
        let mut with_transition = four.clone();
        with_transition.push(member(CA_TRANSITION_FILE));
        assert!(accepted_bundle_names(&with_transition));
        let mut both = with_idle.clone();
        both.push(member(CA_TRANSITION_FILE));
        assert!(!accepted_bundle_names(&both));
        let mut extra = four.clone();
        extra.push(member("notes.json"));
        assert!(!accepted_bundle_names(&extra));
        assert!(!accepted_bundle_names(&four[..3]));
    }

    #[test]
    fn the_product_loader_does_not_apply_the_unsigned_idle_file() {
        let source = include_str!("device_bundle_profile.rs");
        let start = source.find("pub fn load_snapshot").expect("load_snapshot");
        let end = source[start..]
            .find("\npub fn ")
            .map(|at| start + at)
            .expect("next function");
        assert!(
            !source[start..end].contains("apply_carrier_idle_extension"),
            "the product loader must not apply unsigned carrier-idle.json"
        );
    }

    #[test]
    fn pool_of_two_or_more_gets_the_default_policy_and_single_endpoint_none() {
        let single = rendered(&profile(1)).unwrap();
        assert!(single.relay.carrier_failover.is_none());
        for endpoints in [2, 3] {
            let pool = rendered(&profile(endpoints)).unwrap();
            assert_eq!(
                pool.relay.carrier_failover,
                Some(CarrierFailoverSettings::default())
            );
            assert_eq!(pool.relay.endpoints.len(), endpoints);
            // Enrolled transport plan is unchanged by failover.
            assert_eq!(
                pool.relay.transport_priority,
                vec![aegis_core::TunnelTransportFamily::GrpcStream]
            );
            assert_eq!(
                pool.relay.udp_transport_priority,
                Some(vec![aegis_core::TunnelTransportFamily::GrpcDatagram])
            );
            // The installed TOML carries the policy explicitly.
            let toml = toml::to_string_pretty(&pool).unwrap();
            assert!(toml.contains("[relay.carrier_failover]"), "{toml}");
            let reloaded: aegis_core::Settings = toml::from_str(&toml).unwrap();
            assert_eq!(reloaded.relay.carrier_failover, pool.relay.carrier_failover);
        }
    }

    #[test]
    fn explicit_policy_is_bound_by_the_digest_and_rendered_verbatim() {
        let mut value = profile(2);
        let implicit = serde_json::to_vec(&value).unwrap();
        value["carrier_failover"] = json!({"base_cooldown_ms": 2000, "liveness_interval_ms": 0});
        let explicit = serde_json::to_vec(&value).unwrap();
        let settings = rendered(&value).unwrap();
        let policy = settings.relay.carrier_failover.unwrap();
        assert_eq!(policy.base_cooldown_ms, 2000);
        assert!(!policy.liveness_enabled());
        let members = |first: Vec<u8>| [first, b"o".to_vec(), b"i".to_vec(), b"d".to_vec()];
        assert_ne!(
            profile_digest_bytes(&members(implicit)),
            profile_digest_bytes(&members(explicit))
        );
    }

    #[test]
    fn invalid_or_inapplicable_policies_refuse() {
        let cases = [
            (profile(1), json!({})),
            (profile(2), json!(null)),
            (profile(2), json!({"degraded_threshold": 0})),
            (profile(2), json!({"native_fallback": true})),
            (profile(2), json!({"max_networks": 65})),
        ];
        for (mut value, policy) in cases {
            value["carrier_failover"] = policy.clone();
            assert!(rendered(&value).is_err(), "{policy}");
        }
        let mut v3 = profile(1);
        v3["schema"] = "aegis_device_bundle_v3".into();
        v3.as_object_mut().unwrap().remove("relay_endpoints");
        assert!(rendered(&v3).unwrap().relay.carrier_failover.is_none());
        v3["carrier_failover"] = json!({});
        assert!(rendered(&v3).is_err());
    }
}

#[cfg(test)]
mod macos_packet_tests {
    use super::*;
    use serde_json::{json, Value};

    fn profile() -> Value {
        json!({
            "schema": "aegis_device_bundle_v4",
            "relay_server": "198.51.100.10:443",
            "outer_server_name": "relay.test",
            "inner_server_name": "inner.test",
            "relay_endpoints": [{"server": "198.51.100.10:443", "server_name": "relay.test"}],
            "udp": true,
            "product_mode": "full-wide-tun",
            "enrollment": {
                "protocol": "aegis-enrollment-v1",
                "authority_server": "198.51.100.10:9445",
                "outer_server_name": "relay.test",
                "inner_server_name": "enroll.test",
                "automatic_renewal": true,
                "renewal_policy": "same-key-v1"
            }
        })
    }

    fn packet() -> Value {
        json!({"mtu": 1280, "dns_servers": ["198.19.255.2", "fd00:ae61::2"],
            "dns_upstream": "1.1.1.1:53", "max_flows": 256, "idle_ms": 120000})
    }

    #[test]
    fn validates_optional_packet_policy_and_binds_it_in_profile_digest() {
        let mut value = profile();
        let legacy = serde_json::to_vec(&value).unwrap();
        assert!(validate_profile(&legacy).unwrap().macos_packet.is_none());
        value["macos_packet"] = packet();
        let bytes = serde_json::to_vec(&value).unwrap();
        let parsed = validate_profile(&bytes).unwrap();
        assert_eq!(parsed.macos_packet.unwrap().mtu, 1280);
        let mut members = [
            legacy,
            b"outer".to_vec(),
            b"inner".to_vec(),
            b"device".to_vec(),
        ];
        let legacy_digest = profile_digest_bytes(&members);
        members[0] = bytes;
        let packet_digest = profile_digest_bytes(&members);
        assert_ne!(legacy_digest, packet_digest);
        value["macos_packet"]["idle_ms"] = 120001.into();
        members[0] = serde_json::to_vec(&value).unwrap();
        assert!(validate_profile(&members[0]).is_ok());
        assert_ne!(packet_digest, profile_digest_bytes(&members));
    }

    #[test]
    fn rejects_invalid_packet_sections_and_incompatible_profiles() {
        let mut invalid = vec![Value::Null];
        for (key, value) in [
            ("mtu", json!(1279)),
            ("mtu", json!(1501)),
            ("dns_servers", json!([])),
            ("dns_servers", json!(["127.0.0.1"])),
            ("dns_upstream", json!("1.1.1.1:0")),
            ("dns_upstream", json!("[::ffff:1.1.1.1]:53")),
            ("max_flows", json!(0)),
            ("idle_ms", json!(600001)),
            ("unknown", json!(true)),
        ] {
            let mut bad = packet();
            bad[key] = value;
            invalid.push(bad);
        }
        let mut missing = packet();
        missing.as_object_mut().unwrap().remove("dns_upstream");
        invalid.push(missing);
        for section in invalid {
            let mut bad = profile();
            bad["macos_packet"] = section;
            assert!(validate_profile(&serde_json::to_vec(&bad).unwrap()).is_err());
        }
        for (key, value) in [("udp", json!(false)), ("product_mode", json!("socks-only"))] {
            let mut bad = profile();
            bad["macos_packet"] = packet();
            bad[key] = value;
            assert!(validate_profile(&serde_json::to_vec(&bad).unwrap()).is_err());
        }
    }
}

#[cfg(test)]
mod sfu_profile_capability_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn signed_sfu_bundle_is_inert_until_explicit_provider_capability() {
        let profile = json!({
            "schema": "aegis_device_bundle_v4",
            "relay_server": "198.51.100.10:443",
            "outer_server_name": "relay.test",
            "inner_server_name": "inner.test",
            "relay_endpoints": [
                {"server": "198.51.100.10:443", "server_name": "relay.test"},
                {"server": "198.51.100.11:443", "server_name": "media.test"}
            ],
            "carrier_program": {"routes": [
                {"channel": "direct_h2", "endpoint_index": 0},
                {"channel": "sfu_media", "endpoint_index": 1}
            ]},
            "sfu_media": {
                "broker": "198.51.100.12:9447",
                "broker_tls_name": "broker.test",
                "broker_ca_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "media": "198.51.100.11:443",
                "media_tls_name": "media.test",
                "media_ca_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "allowed_media_ips": ["198.51.100.11"]
            },
            "udp": true,
            "product_mode": "full-wide-tun",
            "enrollment": {
                "protocol": "aegis-enrollment-v1",
                "authority_server": "198.51.100.10:9445",
                "outer_server_name": "relay.test",
                "inner_server_name": "enroll.test",
                "automatic_renewal": true,
                "renewal_policy": "same-key-v1"
            }
        });
        let bytes = serde_json::to_vec(&profile).unwrap();
        assert!(validate_profile(&bytes).is_err());
        let accepted = validate_profile_sfu_capability(&bytes).unwrap();
        assert!(accepted.effective_carrier_failover().is_none());
        assert!(policy_settings_with_overlay(
            &accepted,
            Path::new("/var/lib/aegis-identity/client"),
            Path::new("/etc/aegis/client"),
            false
        )
        .is_err());
        policy_settings_with_overlay_sfu_capability(
            &accepted,
            Path::new("/var/lib/aegis-identity/client"),
            Path::new("/etc/aegis/client"),
        )
        .unwrap();
        for (identity, config) in [
            ("/etc/aegis/client", "/etc/aegis/client"),
            ("/etc/aegis/client/private", "/etc/aegis/client"),
            ("/etc/aegis/client", "/etc/aegis/client/snapshot"),
            ("/var/lib/aegis/../identity", "/etc/aegis/client"),
            ("/var/lib/aegis/identity", "etc/aegis/client"),
        ] {
            assert!(
                policy_settings_with_overlay_sfu_capability(
                    &accepted,
                    Path::new(identity),
                    Path::new(config),
                )
                .is_err(),
                "SFU owner admitted overlapping or unclean paths: {identity}, {config}"
            );
        }
        // An authenticated Chrome 157 identity may be carried only by the
        // explicit Linux media owner. Ordinary bundle validation stays shut.
        let mut signed = profile.clone();
        signed["browser_profile_id"] = json!(aegis_chrome_profile::active_browser_profile_id());
        let signed_bytes = serde_json::to_vec(&signed).unwrap();
        assert!(validate_profile(&signed_bytes).is_err());
        #[cfg(all(
            target_os = "linux",
            feature = "sfu-media-vp8",
            feature = "chrome-like-tls"
        ))]
        {
            let signed_profile = validate_profile_sfu_capability(&signed_bytes)
                .expect("signed Chrome157 media owner admission");
            assert_eq!(
                signed_profile.browser_profile_id.as_deref(),
                Some(aegis_chrome_profile::active_browser_profile_id())
            );
            policy_settings_with_overlay_sfu_capability(
                &signed_profile,
                Path::new("/var/lib/aegis-identity/client"),
                Path::new("/etc/aegis/client"),
            )
            .expect("signed Chrome157 media policy");
        }
        signed["browser_profile_id"] = json!("chrome-158.0.8127.18-unqualified");
        assert!(validate_profile_sfu_capability(&serde_json::to_vec(&signed).unwrap()).is_err());
        let mut missing = profile.clone();
        missing.as_object_mut().unwrap().remove("sfu_media");
        assert!(validate_profile_sfu_capability(&serde_json::to_vec(&missing).unwrap()).is_err());
        let mut failover = profile.clone();
        failover["carrier_failover"] = serde_json::to_value(
            aegis_core::brain::carrier_failover::CarrierFailoverSettings::default(),
        )
        .unwrap();
        assert!(validate_profile_sfu_capability(&serde_json::to_vec(&failover).unwrap()).is_err());
        let mut changed = profile;
        changed["sfu_media"]["media"] = json!("198.51.100.13:443");
        assert!(validate_profile_sfu_capability(&serde_json::to_vec(&changed).unwrap()).is_err());
    }
}

#[cfg(test)]
mod own_server_bundle_tests {
    use super::*;
    use aegis_core::wide_product::WideProductMode;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
    use serde_json::json;

    fn signing_ca() -> String {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        params.self_signed(&key).unwrap().pem()
    }

    fn own_server(mode: &str, udp: bool) -> serde_json::Value {
        json!({
            "enrollment": {
                "authority_server": "10.97.0.1:9445",
                "automatic_renewal": true,
                "inner_server_name": "enroll.own.aegis.invalid",
                "outer_server_name": "relay.own.aegis.invalid",
                "protocol": "aegis-enrollment-v1",
                "renewal_policy": "same-key-v1"
            },
            "inner_server_name": "inner.own.aegis.invalid",
            "outer_server_name": "relay.own.aegis.invalid",
            "product_mode": mode,
            "relay_endpoints": [{
                "server": "10.97.0.1:443",
                "server_name": "relay.own.aegis.invalid"
            }],
            "relay_server": "10.97.0.1:443",
            "schema": "aegis_device_bundle_v4",
            "udp": udp
        })
    }

    /// The same checks `invite_package::admit_bundle` applies before an iOS
    /// or macOS client will enroll. Android and Linux use `validate_profile`.
    fn admit_like_the_phone(profile: &[u8], ca: &[u8]) -> Result<()> {
        let parsed = validate_profile(profile)?;
        if parsed.schema != "aegis_device_bundle_v4"
            || parsed.enrollment.is_none()
            || !parsed.udp
            || parsed.mode()? != WideProductMode::FullWideTun
        {
            anyhow::bail!("invite_bundle_invalid");
        }
        for bytes in [ca, ca, ca] {
            validate_ca(bytes)?;
        }
        aegis_core::secure_channel::enrollment::validate_device_ca(ca)
            .map_err(|error| anyhow::anyhow!(error))?;
        Ok(())
    }

    #[test]
    fn own_server_v4_passes_the_phone_and_linux_parsers_and_v3_still_parses() {
        let ca = signing_ca();
        let wide = serde_json::to_vec(&own_server("full-wide-tun", true)).unwrap();
        admit_like_the_phone(&wide, ca.as_bytes()).unwrap();
        let socks = serde_json::to_vec(&own_server("socks-only", false)).unwrap();
        assert_eq!(
            validate_profile(&socks).unwrap().mode().unwrap(),
            WideProductMode::SocksOnly
        );
        assert!(admit_like_the_phone(&socks, ca.as_bytes()).is_err());
        let mut legacy = own_server("full-wide-tun", true);
        legacy["schema"] = json!("aegis_device_bundle_v3");
        legacy.as_object_mut().unwrap().remove("relay_endpoints");
        let legacy_bytes = serde_json::to_vec(&legacy).unwrap();
        assert_eq!(
            validate_profile(&legacy_bytes).unwrap().schema,
            "aegis_device_bundle_v3"
        );
        assert!(admit_like_the_phone(&legacy_bytes, ca.as_bytes()).is_err());
    }
}
