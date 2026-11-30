use super::*;

#[test]
fn azure_host_service_address_and_mapped_alias_are_not_public_egress() {
    for ip in ["168.63.129.16", "::ffff:168.63.129.16"] {
        assert!(validate_target(
            SocketAddr::new(ip.parse().unwrap(), 80),
            &TargetPolicyConfig::default()
        )
        .is_err());
    }
}

#[test]
fn ipv6_compatible_siit_and_outside_global_unicast_are_denied() {
    for ip in [
        "::127.0.0.1",
        "::ffff:ffff",
        "::1:0:0",
        "::192.168.1.1",
        "::1:7f00:1",
        "::ffff:0:127.0.0.1",
        "4000::1",
        "1fff:ffff::1",
        "e000::1",
        "64:ff9b::7f00:1",
    ] {
        assert!(
            validate_target(
                SocketAddr::new(ip.parse().unwrap(), 443),
                &TargetPolicyConfig::default()
            )
            .is_err(),
            "{ip}"
        );
    }
}

#[test]
fn smtp25_is_denied_by_default_and_requires_a_deliberate_port_allowlist() {
    let address = "1.1.1.1:25".parse().unwrap();
    assert_eq!(
        validate_target(address, &TargetPolicyConfig::default()),
        Err(TargetDenyReason::PortNotAllowed)
    );
    let explicit = TargetPolicyConfig {
        allowed_ports: vec![25],
        ..Default::default()
    };
    assert_eq!(validate_target(address, &explicit), Ok(()));
}
