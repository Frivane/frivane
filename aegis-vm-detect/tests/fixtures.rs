use aegis_vm_detect::{assess, collect, Adapter, Facts, DEFAULT_MTU, VM_MTU};
use serde::Deserialize;
use std::fs;

#[derive(Deserialize)]
struct Guest {
    systemd: Option<String>,
    vendor: Option<String>,
    product: Option<String>,
    expected: Option<String>,
}

#[test]
fn vm_vendor_fixture_matrix_and_missing_systemd() {
    let rows: Vec<Guest> = serde_json::from_str(include_str!("fixtures/guests.json")).unwrap();
    for row in rows {
        let result = assess(Facts {
            systemd_vm: row.systemd,
            sys_vendor: row.vendor,
            product_name: row.product,
            ..Facts::default()
        });
        assert_eq!(result.hypervisor, row.expected, "{:?}", result.facts);
        assert_eq!(
            result.tunnel_mtu,
            if row.expected.is_some() {
                VM_MTU
            } else {
                DEFAULT_MTU
            }
        );
        if let Some(notice) = result.notice() {
            assert!(notice.contains("not the host PC"));
            assert!(notice.contains("а не основного ПК"));
        }
    }
}

fn vbox(default_route: bool, address: &str) -> Facts {
    Facts {
        product_name: Some("VirtualBox".into()),
        adapters: vec![Adapter {
            name: "enp0s3".into(),
            default_route,
            ipv4: vec![address.parse().unwrap()],
            driver: Some("e1000".into()),
            mtu: Some(1500),
            ..Adapter::default()
        }],
        ..Facts::default()
    }
}

#[test]
fn vbox_nat_is_a_risk_not_a_claim_of_blocked_udp_or_double_nat() {
    let result = assess(vbox(true, "10.0.2.15"));
    assert!(result.prefer_tcp);
    assert_eq!(result.nat_risk, "virtualbox_nat_signature");
    assert_eq!(result.double_nat, "unverified_offline");
    assert_eq!(result.outer_udp, "unverified_offline");
    assert_eq!(result.tunnel_mtu, 1280);
    assert!(result.notice().unwrap().contains("TCP carriers (H2/WS)"));
    for (default, address) in [
        (false, "10.0.2.15"),
        (true, "192.168.1.25"),
        (true, "10.0.2.2"),
    ] {
        assert_ne!(
            assess(vbox(default, address)).nat_risk,
            "virtualbox_nat_signature"
        );
    }
    let mut bare = vbox(true, "10.0.2.15");
    bare.product_name = Some("OptiPlex".into());
    assert!(!assess(bare).prefer_tcp);
}

#[test]
fn virtio_and_e1000_are_facts_not_proof_of_nat_or_a_vm() {
    for driver in ["virtio_net", "e1000", "e1000e", "hv_netvsc", "vmxnet3"] {
        let mut facts = vbox(true, "192.168.1.25");
        facts.product_name = None;
        facts.adapters[0].driver = Some(driver.into());
        let result = assess(facts);
        assert!(result.hypervisor.is_none());
        assert!(!result.prefer_tcp);
        assert_eq!(result.facts.adapters[0].driver.as_deref(), Some(driver));
    }
}

#[test]
fn mtu_uses_active_uplink_and_ipv6_minimum() {
    let mut facts = vbox(true, "192.168.1.25");
    facts.adapters[0].mtu = Some(9000);
    assert_eq!(assess(facts.clone()).tunnel_mtu, 1280);
    facts.adapters[0].mtu = Some(1200);
    assert!(assess(facts.clone())
        .notice()
        .unwrap()
        .contains("below 1280"));
    facts.product_name = None;
    for (outer, expected) in [(1200, 1280), (1400, 1400), (9000, 1500)] {
        facts.adapters[0].mtu = Some(outer);
        assert_eq!(assess(facts.clone()).tunnel_mtu, expected);
    }
    facts.adapters[0].default_route = false;
    assert_eq!(assess(facts).tunnel_mtu, 1500);
}

#[test]
fn filesystem_fixture_routes_adapters_and_guest_additions() {
    let root = tempfile::tempdir().unwrap();
    let put = |name: &str, data: &str| {
        let path = root.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    };
    put("sys/class/dmi/id/sys_vendor", "innotek GmbH\n");
    put("sys/class/dmi/id/product_name", "VirtualBox\n");
    put(
        "proc/net/route",
        include_str!("fixtures/virtualbox-route.txt"),
    );
    for nic in ["enp0s3", "eth1", "eth2"] {
        put(&format!("sys/class/net/{nic}/mtu"), "1500\n");
        put(&format!("sys/class/net/{nic}/device/vendor"), "0x8086\n");
        put(&format!("sys/class/net/{nic}/device/device"), "0x100e\n");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        "/fixture/drivers/e1000",
        root.path().join("sys/class/net/enp0s3/device/driver"),
    )
    .unwrap();
    fs::create_dir_all(root.path().join("sys/module/vboxguest")).unwrap();
    put("usr/sbin/VBoxService", "fixture");
    put(
        "proc/self/mountinfo",
        "20 1 0:44 / /share rw - vboxsf share rw\n21 1 0:45 / /mnt rw - virtiofs share rw\n",
    );
    let facts = collect(
        root.path(),
        None,
        &[("enp0s3".into(), "10.0.2.15".parse().unwrap())],
    );
    let result = assess(facts);
    assert!(result.prefer_tcp);
    let nic = &result.facts.adapters[0];
    assert_eq!(nic.gateway.unwrap().to_string(), "10.0.2.2");
    assert!(nic.default_route);
    assert!(!result.facts.adapters[1].default_route);
    assert!(!result.facts.adapters[2].default_route); // reject route, even with lower metric
    #[cfg(unix)]
    assert_eq!(nic.driver.as_deref(), Some("e1000"));
    assert_eq!(nic.pci_vendor.as_deref(), Some("0x8086"));
    assert_eq!(
        result.facts.guest_additions,
        ["module:vboxguest", "installed:usr/sbin/VBoxService"]
    );
    assert_eq!(result.facts.shared_filesystems, ["vboxsf", "virtiofs"]);
    let encoded = serde_json::to_string(&result).unwrap();
    assert_eq!(
        serde_json::from_str::<aegis_vm_detect::Assessment>(&encoded)
            .unwrap()
            .tunnel_mtu,
        1280
    );
}

#[test]
fn missing_or_oversized_files_remain_unknown_not_bare_metal_proof() {
    let root = tempfile::tempdir().unwrap();
    let empty = collect(root.path(), None, &[]);
    assert!(empty.unavailable.contains(&"dmi".to_string()));
    assert!(empty.unavailable.contains(&"default_routes".to_string()));
    assert!(empty.unavailable.contains(&"network_adapters".to_string()));
    assert!(assess(empty).hypervisor.is_none());
    fs::create_dir_all(root.path().join("sys/class/dmi/id")).unwrap();
    fs::write(
        root.path().join("sys/class/dmi/id/product_name"),
        "VirtualBox".repeat(9000),
    )
    .unwrap();
    assert!(collect(root.path(), None, &[]).product_name.is_none());
}
