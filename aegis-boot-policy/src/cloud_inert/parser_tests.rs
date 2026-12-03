use super::*;

#[test]
fn passive_network_data_has_a_closed_grammar_without_filename_exceptions() {
    let raw = b"# installer data\nnetwork:\n  version: 2\n  ethernets:\n    enp1s0:\n      dhcp4: true\n      dhcp6: false\n";
    assert!(config::passive_network(raw).is_ok());
    assert!(
        config::passive_network(b"network:\n  ethernets:\n    eth0:\n      dhcp4: true\n").is_ok()
    );
    for bad in [
        [raw.as_slice(), b"datasource_list: [NoCloud]\n"].concat(),
        [raw.as_slice(), b"runcmd: [true]\n"].concat(),
        [raw.as_slice(), b"network:\n"].concat(),
        raw.iter().copied().filter(|b| *b != b'\n').collect(),
        String::from_utf8_lossy(raw)
            .replace("true", "!!bool true")
            .into_bytes(),
        String::from_utf8_lossy(raw)
            .replace("true", "&default true")
            .into_bytes(),
        String::from_utf8_lossy(raw)
            .replace("true", "*default")
            .into_bytes(),
        String::from_utf8_lossy(raw)
            .replace("dhcp6", "dhcp4")
            .into_bytes(),
        String::from_utf8_lossy(raw)
            .replace("dhcp4: true", "dhcp4: true # ambiguous")
            .into_bytes(),
        b"network:\n  ethernets:\n    eth0:\n".to_vec(),
        b"network:\n  version: 2\n".to_vec(),
        b"network: {ethernets: {eth0: {dhcp4: true}}}\n".to_vec(),
    ] {
        assert!(config::passive_network(&bad).is_err());
    }
}

#[test]
fn mounted_policy_cannot_be_substituted_by_a_network_or_bind_mount() {
    let good = b"42 1 8:1 / /root rw - ext4 /dev/vda1 rw\n";
    assert!(mounts::verify(good, "/root").is_ok());
    for bad in [
        b"42 1 0:1 / /root rw - nfs server:/root rw\n".as_slice(),
        b"42 1 0:1 / /root rw - overlay overlay rw\n".as_slice(),
        b"42 1 8:1 / /root rw - ext4 /dev/vda1 rw\n43 42 8:2 / /root/etc rw - ext4 /dev/vdb1 rw\n"
            .as_slice(),
        b"42 1 8:1 / /root rw - ext4 /dev/vda1 rw\n43 42 0:1 / /root/run rw - nfs server:/run rw\n"
            .as_slice(),
        b"42 1 8:1 / /root rw - ext4 /dev/vda1 rw\n42 1 8:1 / /root rw - ext4 /dev/vda1 rw\n"
            .as_slice(),
    ] {
        assert!(mounts::verify(bad, "/root").is_err());
    }
    assert!(mounts::verify(good, "/sysroot").is_err());
    assert!(mounts::verify(good, "/tmp").is_err());
}

#[test]
fn command_refuses_unknown_inputs_and_never_admits_an_unsupported_host() {
    for arguments in [
        vec![],
        vec!["inspect", "--root", "/tmp"],
        vec!["permit"],
        vec!["mounted-root", "/tmp"],
    ] {
        let arguments: Vec<String> = arguments.into_iter().map(String::from).collect();
        assert!(run(&arguments).is_err());
    }
    #[cfg(not(target_os = "linux"))]
    {
        let raw = run(&["inspect".into()]).unwrap();
        let receipt: Receipt = serde_json::from_slice(&raw).unwrap();
        assert!(!receipt.proven_inert);
        assert!(!receipt.evidence.recurring_barrier);
        assert_eq!(receipt.evidence.reason, "linux_required");
    }
}

const UNIT: &[u8] = b"[Unit]\nDescription=arbitrary description\nDefaultDependencies=no\nWants=cloud-init-local.service\nAfter=network.target\n[Service]\nType=oneshot\nExecStart=/usr/bin/cloud-init init\nRemainAfterExit=yes\n";

#[test]
fn parse_package_states_without_rc_shortcuts() {
    for name in PACKAGES {
        let states = packages::states(
            format!("Package: {name}\nStatus: unknown ok not-installed\n\n").as_bytes(),
        )
        .unwrap();
        assert!(packages::absent(&states).is_ok());
        for status in [
            "install ok installed",
            "install ok unpacked",
            "install reinstreq half-installed",
            "install ok half-configured",
            "install ok triggers-pending",
            "deinstall ok config-files",
            "unknown reinstreq not-installed",
            "hold ok not-installed",
        ] {
            let raw = format!("Package: {name}\nStatus: {status}\nArchitecture: all\n\n");
            assert!(
                packages::absent(&packages::states(raw.as_bytes()).unwrap()).is_err(),
                "{name} {status}"
            );
        }
    }
    for raw in [
        "Package: cloud-init\n",
        "Package: cloud-init\nStatus: install ok unknown\n",
        "Package: cloud-init\nStatus: unknown ok not-installed\n continuation\n",
        "Package: cloud-init\nPackage: cloud-init-base\nStatus: unknown ok not-installed\n",
        "Package: cloud-init\nStatus: unknown ok not-installed",
    ] {
        assert!(packages::states(raw.as_bytes()).is_err(), "{raw}");
    }
}

#[test]
fn structural_unit_proof_has_no_unit_sha_allowlist() {
    assert!(unit::parse(UNIT).is_ok());
    assert_eq!(
        unit::dropins("cloud-init-local.service"),
        [
            "cloud-init-local.service.d",
            "service.d",
            "cloud-.service.d",
            "cloud-init-.service.d"
        ]
    );
    assert!(unit::cloud("cloud-init.service"));
    let empty: BTreeMap<String, String> = unit::FIELDS
        .iter()
        .map(|key| ((*key).into(), String::new()))
        .collect();
    let encoded: String = empty
        .iter()
        .map(|(key, value)| format!("{key}={value}\n"))
        .collect();
    assert_eq!(unit::properties(&encoded).unwrap(), empty);
    assert!(unit::quiet(&empty, "cloud-init.service", "").is_err());
    let changed_description = String::from_utf8(UNIT.to_vec())
        .unwrap()
        .replace("arbitrary description", "not a whitelisted unit digest");
    assert!(unit::parse(changed_description.as_bytes()).is_ok());
    for suffix in [
        "ExecCondition=/usr/bin/false\n",
        "ExecStartPre=/usr/bin/true\n",
        "ExecStartPost=/usr/bin/true\n",
        "ExecStop=/usr/bin/true\n",
        "Environment=X=1\n",
        "ExecStart=/usr/bin/cloud-init modules\n",
    ] {
        assert!(
            unit::parse(&[UNIT, suffix.as_bytes()].concat()).is_err(),
            "{suffix}"
        );
    }
    for command in [
        "/bin/sh -c init",
        "-/usr/bin/cloud-init init",
        "/usr/bin/env cloud-init",
        "/usr/bin/python3 -m cloudinit",
        "/usr/bin/cloud-init %i",
        "/usr/bin/cloud-init $ARGS",
    ] {
        let raw = String::from_utf8_lossy(UNIT).replace("/usr/bin/cloud-init init", command);
        assert!(unit::parse(raw.as_bytes()).is_err(), "{command}");
    }
}

#[test]
fn unit_exec_allowlist_requires_the_exact_cloud_init_path() {
    for arguments in [
        "init --local",
        "init",
        "modules --mode=config",
        "modules --mode=final",
    ] {
        let raw = String::from_utf8_lossy(UNIT)
            .replace("cloud-init init", &format!("cloud-init {arguments}"));
        let parsed = unit::parse(raw.as_bytes()).unwrap();
        assert_eq!(parsed.executable, "/usr/bin/cloud-init");
        assert_eq!(
            parsed.argv,
            format!("/usr/bin/cloud-init {arguments}")
                .split_ascii_whitespace()
                .collect::<Vec<_>>()
        );
    }
    for command in [
        "/bin/sh -c init",
        "/bin/bash -c init",
        "/bin/dash -c init",
        "/usr/bin/env cloud-init init",
        "/bin/busybox sh init",
        "/usr/bin/python -m cloudinit",
        "/usr/bin/python3 -m cloudinit",
        "/usr/bin/python3.12 -m cloudinit",
        "/usr/local/bin/python3.14 -m cloudinit",
        "/usr/bin/perl cloud-init",
        "/usr/bin/ruby cloud-init",
        "/usr/bin/node cloud-init",
        "/usr/bin/systemd-run /usr/bin/cloud-init init",
        "/usr/bin/snap wait system seed.loaded",
        "/usr/bin/true",
        "/opt/custom-interpreter /usr/bin/cloud-init init",
        "/bin/cloud-init init",
        "/usr/sbin/cloud-init init",
        "/usr/local/bin/cloud-init init",
        "/usr/local/sbin/cloud-init init",
        "/opt/cloud-init init",
        "/usr/bin/cloud-init-helper init",
        "/usr/bin/cloud-init.real init",
        "/usr/bin/cloud-init/init",
    ] {
        let raw = String::from_utf8_lossy(UNIT).replace("/usr/bin/cloud-init init", command);
        assert_eq!(
            unit::parse(raw.as_bytes()),
            Err("unit_wrapper"),
            "{command}"
        );
    }
    for path in [
        "cloud-init",
        "/usr//bin/cloud-init",
        "/usr/bin/./cloud-init",
        "/usr/bin/../bin/cloud-init",
        "/usr/bin/cloud-init/",
    ] {
        let raw = String::from_utf8_lossy(UNIT).replace("/usr/bin/cloud-init", path);
        assert_eq!(unit::parse(raw.as_bytes()), Err("unit_command"), "{path}");
    }
}

#[test]
fn corrupt_or_unknown_json_receipt_never_deserializes() {
    let receipt = Receipt {
        proven_inert: false,
        evidence: Evidence::new("host"),
    };
    let mut value = serde_json::to_value(&receipt).unwrap();
    value["unknown"] = true.into();
    assert!(serde_json::from_value::<Receipt>(value).is_err());
    let raw = serde_json::to_string(&receipt).unwrap();
    let extra = raw.replace(
        "\"rechecked\":false",
        "\"rechecked\":false,\"future_fact\":true",
    );
    assert!(serde_json::from_str::<Receipt>(&extra).is_err());
    let duplicate = raw.replacen(
        "\"proven_inert\":false",
        "\"proven_inert\":false,\"proven_inert\":true",
        1,
    );
    assert!(serde_json::from_str::<Receipt>(&duplicate).is_err());
}
