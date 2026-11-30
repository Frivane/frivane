use super::GUARD;
use crate::guard::parse;

#[test]
fn v1_v2_and_typed_optional_fields() {
    let v1 = GUARD
        .replace("aegis_device_guard_v2", "aegis_device_guard_v1")
        .replace(
            "management_address_policy=current_local",
            "management_ipv4=192.0.2.1\nmanagement_ipv6=",
        );
    for valid in [
        GUARD.to_owned(),
        v1,
        format!("{GUARD}capture_profile=wide-redirect-safe\n"),
        format!("{GUARD}lan_access=allow\nlan_prefixes=10.8.0.0/24,192.168.5.0/24,fe80::/64\n"),
        format!(
            "{GUARD}foreign_policy=filter_only\nufw_integrity_sha256={}\n",
            "a".repeat(64)
        ),
    ] {
        assert!(parse(valid.as_bytes()).unwrap());
        assert!(!parse(valid.replace("armed=1", "armed=0").as_bytes()).unwrap());
    }
}

#[test]
fn each_required_field_is_required() {
    for line in GUARD.lines() {
        assert!(
            parse(GUARD.replace(&format!("{line}\n"), "").as_bytes()).is_err(),
            "{line}"
        );
    }
}

#[test]
fn empty_unknown_duplicate_and_auto_guard_refuse() {
    for invalid in [
        String::new(),
        "x".repeat(16385),
        format!("{GUARD}armed=1\n"),
        format!("{GUARD}auto_owner=1\n"),
        GUARD.replace("aegis_device_guard_v2", "unknown"),
        GUARD.replace(
            "service=aegis-client.service",
            "service=aegis-auto@x.service",
        ),
        GUARD.replace("absent_verified", "present"),
        GUARD.replace("armed=1", "armed=x"),
        GUARD.replace("eth0", "lo"),
        GUARD.replace("eth0", "aegis-tun0"),
        GUARD.replace("aegis-tun0", "other"),
        GUARD.replace("dhcp4=1", "dhcp4=x"),
    ] {
        assert!(parse(invalid.as_bytes()).is_err(), "{invalid}");
    }
    assert!(parse(&[255]).is_err());
}

#[test]
fn ports_are_unique_bounded_and_canonical() {
    for ports in [
        "0",
        "01",
        "65536",
        "22,22",
        "-1",
        "1,2,3,4,5,6,7,8,9",
        "22,",
    ] {
        assert!(parse(
            GUARD
                .replace("management_ports=22", &format!("management_ports={ports}"))
                .as_bytes()
        )
        .is_err());
    }
}

#[test]
fn lan_rejects_nonprivate_noncanonical_duplicate_and_unsorted_prefixes() {
    for suffix in [
        "lan_access=allow\n",
        "lan_prefixes=\n",
        "lan_access=block\nlan_prefixes=10.0.0.0/8\n",
        "lan_access=allow\nlan_prefixes=192.0.2.0/24\n",
        "lan_access=allow\nlan_prefixes=10.1.0.0/8\n",
        "lan_access=allow\nlan_prefixes=192.168.0.0/16,10.0.0.0/8\n",
        "lan_access=allow\nlan_prefixes=10.0.0.0/8,10.0.0.0/8\n",
        "lan_access=allow\nlan_prefixes=::/0\n",
    ] {
        assert!(
            parse(format!("{GUARD}{suffix}").as_bytes()).is_err(),
            "{suffix}"
        );
    }
}

#[test]
fn network_manager_requires_complete_consistent_methods() {
    let valid = format!("{}manager_connection_uuid=12345678-abcd-abcd-abcd-123456789abc\nmanager_ipv4_method=auto\nmanager_ipv6_method=disabled\n",
        GUARD.replace("systemd-networkd.service", "NetworkManager.service"));
    assert!(parse(valid.as_bytes()).is_ok());
    for text in [
        valid.replace("manager_ipv4_method=auto", "manager_ipv4_method=manual"),
        valid.replace("manager_ipv6_method=disabled", "manager_ipv6_method=auto"),
        valid.replace("12345678-abcd-abcd-abcd-123456789abc", "UNKNOWN"),
        valid.replace("manager_ipv6_method=disabled\n", ""),
    ] {
        assert!(parse(text.as_bytes()).is_err());
    }
}

#[test]
fn legacy_management_addresses_are_typed() {
    let v1 = GUARD
        .replace("aegis_device_guard_v2", "aegis_device_guard_v1")
        .replace(
            "management_address_policy=current_local",
            "management_ipv4=192.0.2.1\nmanagement_ipv6=",
        );
    for address in [
        "",
        "127.0.0.1",
        "0.0.0.0",
        "203.0.113.231",
        "::1",
        "fe80::1%eth0",
    ] {
        assert!(parse(v1.replace("192.0.2.1", address).as_bytes()).is_err());
    }
}
