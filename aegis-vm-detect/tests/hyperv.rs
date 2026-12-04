use aegis_vm_detect::{assess, collect, Adapter, Facts};
use std::fs;

#[test]
fn vmbus_identifies_dmiless_guest_but_loaded_module_alone_does_not() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("sys/module/hv_vmbus")).unwrap();
    assert!(assess(collect(root.path(), None, &[])).hypervisor.is_none());
    fs::create_dir_all(
        root.path()
            .join("sys/bus/vmbus/devices/00112233-4455-6677-8899-aabbccddeeff"),
    )
    .unwrap();
    let vm = assess(collect(root.path(), None, &[]));
    assert_eq!(vm.hypervisor.as_deref(), Some("Hyper-V"));
    assert!(vm.prefer_tcp);
    assert_eq!(vm.tunnel_mtu, 1280);
}

#[test]
fn hyperv_subnet_and_sriov_vf_do_not_prove_nat_or_pin_a_dns_address() {
    for driver in ["hv_netvsc", "mlx5_core"] {
        for address in ["172.23.96.5", "192.168.10.5", "203.0.113.5"] {
            let vm = assess(Facts {
                systemd_vm: Some("microsoft".into()),
                adapters: vec![Adapter {
                    name: "eth0".into(),
                    default_route: true,
                    driver: Some(driver.into()),
                    ipv4: vec![address.parse().unwrap()],
                    mtu: Some(1500),
                    ..Adapter::default()
                }],
                ..Facts::default()
            });
            assert_eq!(vm.hypervisor.as_deref(), Some("Hyper-V"));
            assert_ne!(vm.nat_risk, "virtualbox_nat_signature");
            assert_eq!(vm.outer_udp, "unverified_offline");
            assert!(vm.prefer_tcp);
        }
    }
}
