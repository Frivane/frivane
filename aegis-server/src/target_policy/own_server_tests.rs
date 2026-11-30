use super::*;

#[test]
fn legacy_full_profile_does_not_implicitly_allow_local_networks() {
    let policy = TargetPolicyConfig {
        profile: TargetPolicyProfile::FullVpnEgress,
        ..Default::default()
    };
    for ip in [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.0.1",
        "100.64.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "203.0.113.231",
        "::",
        "::1",
        "fc00::1",
        "fd00:ec2::254",
        "fe80::a9fe:a9fe",
        "fec0::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:10.1.2.3",
        "::ffff:100.64.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b:1::a9fe:a9fe",
    ] {
        assert!(
            validate_target(SocketAddr::new(ip.parse().unwrap(), 443), &policy).is_err(),
            "{ip}"
        );
    }
}

#[test]
fn normal_public_egress_remains_available() {
    for ip in ["1.1.1.1", "2606:4700:4700::1111", "::ffff:1.1.1.1"] {
        assert_eq!(
            validate_target(
                SocketAddr::new(ip.parse().unwrap(), 443),
                &TargetPolicyConfig::default()
            ),
            Ok(())
        );
    }
}

#[test]
fn local_interface_addresses_and_mapped_aliases_are_denied() {
    let policy = TargetPolicyConfig::default();
    for ip in local_targets::interface_addresses().unwrap() {
        assert!(validate_target(SocketAddr::new(ip, 443), &policy).is_err());
        if let IpAddr::V4(ip) = ip {
            assert!(
                validate_target(SocketAddr::new(ip.to_ipv6_mapped().into(), 443), &policy).is_err()
            );
        }
    }
}

#[test]
fn local_access_requires_both_explicit_profile_and_opt_in() {
    let private = "10.0.0.1:443".parse().unwrap();
    let mut policy = TargetPolicyConfig {
        allow_local_network: true,
        ..Default::default()
    };
    assert!(validate_target(private, &policy).is_err());
    policy.profile = TargetPolicyProfile::FullVpnEgress;
    assert_eq!(validate_target(private, &policy), Ok(()));
    assert_eq!(
        validate_target("127.0.0.1:0".parse().unwrap(), &policy),
        Err(TargetDenyReason::PortZero)
    );
    policy.allowed_ports = vec![443];
    assert_eq!(
        validate_target("127.0.0.1:80".parse().unwrap(), &policy),
        Err(TargetDenyReason::PortNotAllowed)
    );
}

#[test]
fn advertised_nat_address_is_denied_also_as_mapped_ipv6() {
    let policy = TargetPolicyConfig {
        blocked_addresses: vec![
            "8.8.8.8".parse().unwrap(),
            "2606:4700::1234".parse().unwrap(),
        ],
        ..Default::default()
    };
    for ip in ["8.8.8.8", "::ffff:8.8.8.8", "2606:4700::1234"] {
        assert_eq!(
            validate_target(SocketAddr::new(ip.parse().unwrap(), 443), &policy),
            Err(TargetDenyReason::RelayHostAddress)
        );
    }
}
