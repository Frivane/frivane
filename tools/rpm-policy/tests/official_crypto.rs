//! Подготовка: scripts/qa/almalinux/prepare-fixtures.py. Сеть из Rust-теста не вызывается.
use aegis_rpm_policy::{
    boot,
    coexistence::*,
    database,
    package::{Identity, VerifiedPackage},
    sha256, Error,
};
use std::path::PathBuf;

mod support;
fn cache() -> PathBuf {
    PathBuf::from(
        std::env::var_os("AEGIS_ALMA_FIXTURES").expect("authenticated fixture cache required"),
    )
}
fn load(name: &str) -> (Vec<u8>, Identity, String) {
    let meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(cache().join(format!("{name}.json"))).unwrap())
            .unwrap();
    (
        std::fs::read(cache().join(format!("{name}.rpm"))).unwrap(),
        Identity {
            name: meta["name"].as_str().unwrap().into(),
            epoch: meta["epoch"].as_str().unwrap().parse().unwrap(),
            version: meta["ver"].as_str().unwrap().into(),
            release: meta["rel"].as_str().unwrap().into(),
            arch: meta["arch"].as_str().unwrap().into(),
        },
        meta["sha256"].as_str().unwrap().into(),
    )
}
fn official(name: &str) -> VerifiedPackage {
    let (bytes, id, hash) = load(name);
    VerifiedPackage::verify(
        &bytes,
        &hash,
        &id,
        &std::fs::read(cache().join("keys.gpg")).unwrap(),
        &aegis_rpm_policy::signature::TrustAnchor::alma98_snapshot(),
    )
    .unwrap()
}

#[test]
#[ignore = "requires authenticated AlmaLinux package cache and gpg"]
fn official_rpm_signatures_payload_hashes_and_file_tables_verify() {
    for name in [
        "dracut",
        "dracut-network",
        "firewalld",
        "selinux-policy-targeted",
        "systemd",
    ] {
        let p = official(name);
        assert_eq!(p.identity().name, name);
        assert!(!p.files().is_empty());
    }
}

#[test]
#[ignore = "requires authenticated AlmaLinux package cache and gpg"]
fn altered_header_payload_signer_and_nevra_never_admit() {
    let (bytes, id, hash) = load("dracut");
    let _ = official("dracut");
    let keys = std::fs::read(cache().join("keys.gpg")).unwrap();
    for offset in [0, 96, bytes.len() / 2, bytes.len() - 1] {
        let mut changed = bytes.clone();
        changed[offset] ^= 1;
        assert!(VerifiedPackage::verify(
            &changed,
            &hash,
            &id,
            &keys,
            &aegis_rpm_policy::signature::TrustAnchor::alma98_snapshot()
        )
        .is_err());
        // Переписанный sidecar не заменяет OpenPGP-подпись и payload digest.
        assert!(VerifiedPackage::verify(
            &changed,
            &sha256(&changed),
            &id,
            &keys,
            &aegis_rpm_policy::signature::TrustAnchor::alma98_snapshot()
        )
        .is_err());
    }
    // Меняется именно содержимое подписанного заголовка, не lead/signature.
    let original = aegis_rpm_policy::rpm_header::Envelope::parse(&bytes).unwrap();
    let header_start = original.header.raw().as_ptr() as usize - bytes.as_ptr() as usize;
    let release_offset = original
        .header
        .raw()
        .windows(id.release.len())
        .position(|part| part == id.release.as_bytes())
        .unwrap();
    let mut changed = bytes.clone();
    changed[header_start + release_offset] ^= 1;
    assert!(VerifiedPackage::verify(
        &changed,
        &sha256(&changed),
        &id,
        &keys,
        &aegis_rpm_policy::signature::TrustAnchor::alma98_snapshot()
    )
    .is_err());
    let mut wrong = id.clone();
    wrong.release.push('x');
    assert!(VerifiedPackage::verify(
        &bytes,
        &hash,
        &wrong,
        &keys,
        &aegis_rpm_policy::signature::TrustAnchor::alma98_snapshot()
    )
    .is_err());
    assert!(VerifiedPackage::verify(
        &bytes,
        &hash,
        &id,
        &keys,
        &aegis_rpm_policy::signature::TrustAnchor::from_authenticated_manifest(
            "1111111111111111111111111111111111111111",
            &sha256(&keys),
            u64::MAX
        )
        .unwrap()
    )
    .is_err());
    assert!(VerifiedPackage::verify(
        &bytes,
        &hash,
        &id,
        b"not a keyring",
        &aegis_rpm_policy::signature::TrustAnchor::alma98_snapshot()
    )
    .is_err());
}

#[test]
#[ignore = "requires authenticated AlmaLinux package cache and gpg"]
fn rhel_plan_refuses_ubuntu_cloud_network_and_unreviewed_dracut() {
    let p = official("dracut");
    let mut host = support::host();
    let plan = boot::plan(&host, b"retained ordinary image", &p, p.artifact_sha256()).unwrap();
    assert!(plan.drop_in().contains("network-manager"));
    for case in 0..6 {
        host = support::host();
        match case {
            0 => host.os_id = "ubuntu".into(),
            1 => host.version_id = "9.7".into(),
            2 => host.root_fstype = "nfs".into(),
            3 => host.cloud_indicators.push("cloud-init".into()),
            4 => host.cmdline.push_str(" ip=dhcp"),
            _ => host.arch = "aarch64".into(),
        }
        assert!(boot::plan(&host, b"original", &p, p.artifact_sha256()).is_err());
    }
    assert!(boot::plan(&support::host(), b"original", &p, &"0".repeat(64)).is_err());
}

#[test]
#[ignore = "requires authenticated AlmaLinux package cache and gpg"]
fn initrd_payload_uses_actual_signed_systemd_and_dracut_bytes() {
    let systemd = official("systemd");
    let dracut = official("dracut");
    let elf = std::fs::read(cache().join("systemd.bin")).unwrap();
    let library = std::fs::read(cache().join("dracut-lib.sh")).unwrap();
    let mode = systemd
        .files()
        .iter()
        .find(|f| f.path == "/usr/lib/systemd/systemd")
        .unwrap()
        .mode;
    let library_path = "usr/lib/dracut/modules.d/99base/dracut-lib.sh";
    let lib_mode = dracut
        .files()
        .iter()
        .find(|f| f.path == format!("/{library_path}"))
        .unwrap()
        .mode;
    let host = support::host();
    let files = vec![
        ("init", b"usr/lib/systemd/systemd".as_slice(), 0o120777),
        ("usr/lib/systemd/systemd", elf.as_slice(), mode),
        (library_path, library.as_slice(), lib_mode),
        (
            "usr/lib/dracut/modules.txt",
            b"base\nrootfs-block\nsystemd\n".as_slice(),
            0o100644,
        ),
        (
            "etc/cmdline.d/95root-dev.conf",
            host.cmdline.as_bytes(),
            0o100644,
        ),
    ];
    let baseline = vec![systemd, dracut];
    let good = support::archive(&files);
    let proof = boot::verify_archive(&good, &baseline, &host).unwrap();
    let plan = boot::plan(
        &host,
        b"ordinary retained image",
        &baseline[1],
        baseline[1].artifact_sha256(),
    )
    .unwrap();
    assert!(plan
        .check_boot_observation(&host.boot_id, plan.kernel(), &good, &proof)
        .is_err());
    plan.check_boot_observation(
        "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb",
        plan.kernel(),
        &good,
        &proof,
    )
    .unwrap();
    assert!(plan
        .check_boot_observation(
            "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb",
            plan.kernel(),
            b"altered image",
            &proof
        )
        .is_err());
    let mut changed = files.clone();
    changed[3].1 = b"base\nrootfs-block\nnetwork-manager\n";
    assert!(boot::verify_archive(&support::archive(&changed), &baseline, &host).is_err());
    let mut changed = files.clone();
    changed[1].1 = b"foreign ELF";
    assert!(boot::verify_archive(&support::archive(&changed), &baseline, &host).is_err());
    let mut changed = files.clone();
    changed.push(("etc/ld.so.preload", b"/foreign.so", 0o100644));
    assert!(boot::verify_archive(&support::archive(&changed), &baseline, &host).is_err());
    let mut changed = files.clone();
    changed.push(("lib/systemd/systemd", elf.as_slice(), mode));
    assert!(boot::verify_archive(&support::archive(&changed), &baseline, &host).is_err());
    let mut changed = files.clone();
    changed[4].1 = b"root=UUID=00000000-0000-0000-0000-000000000000 ro";
    assert!(boot::verify_archive(&support::archive(&changed), &baseline, &host).is_err());
    let mut relocated = files.clone();
    relocated[2].0 = "usr/lib/dracut-lib.sh";
    boot::verify_archive(&support::archive(&relocated), &baseline, &host).unwrap();
}

fn chain(own: bool) -> Chain {
    Chain {
        family: "inet".into(),
        table: if own { "aegis_guard" } else { "firewalld" }.into(),
        name: "output".into(),
        kind: "filter".into(),
        hook: "output".into(),
        priority: if own { -300 } else { 0 },
        policy: if own { "drop" } else { "accept" }.into(),
        rules: vec![],
    }
}
fn firewall(unit: &str) -> FirewallFacts {
    FirewallFacts {
        backend: "nftables".into(),
        firewalld_state: "active".into(),
        nftables_service: "inactive-disabled".into(),
        runtime_sha256: "a".repeat(64),
        permanent_sha256: "b".repeat(64),
        loaded_fragment_sha256: unit.into(),
        zones: vec!["public".into()],
        policies: vec![],
        direct_rules: vec![],
        unit_dropins: vec![],
        forwarding: vec![],
        chains: vec![chain(false)],
    }
}

#[test]
#[ignore = "requires authenticated AlmaLinux package cache and gpg"]
fn firewalld_profile_keeps_closed_guard_and_rejects_reload_loss_or_drift() {
    let package = official("firewalld");
    let unit = &package
        .files()
        .iter()
        .find(|f| f.path == "/usr/lib/systemd/system/firewalld.service")
        .unwrap()
        .sha256;
    let facts = firewall(unit);
    let own = vec![chain(true)];
    let baseline = FirewallBaseline::capture(
        facts.clone(),
        &package,
        package.artifact_sha256(),
        unit,
        own.clone(),
    )
    .unwrap();
    baseline
        .verify_event(&facts, &own, package.artifact_sha256())
        .unwrap();
    assert!(baseline
        .verify_event(&facts, &[], package.artifact_sha256())
        .is_err());
    for case in 0..7 {
        let mut changed = facts.clone();
        match case {
            0 => changed.backend = "iptables".into(),
            1 => changed.firewalld_state = "inactive".into(),
            2 => changed.direct_rules.push("rule".into()),
            3 => changed.unit_dropins.push("foreign.conf".into()),
            4 => changed.nftables_service = "active".into(),
            5 => changed.chains[0].kind = "nat".into(),
            _ => changed.permanent_sha256 = "c".repeat(64),
        }
        assert!(baseline
            .verify_event(&changed, &own, package.artifact_sha256())
            .is_err());
    }
    let mut unsafe_guard = own;
    unsafe_guard[0].rules.push(r#"[{"accept":null}]"#.into());
    assert!(FirewallBaseline::capture(
        facts,
        &package,
        package.artifact_sha256(),
        unit,
        unsafe_guard
    )
    .is_err());
}

#[test]
#[ignore = "requires authenticated AlmaLinux package cache and gpg"]
fn selinux_global_enforcing_never_hides_permissive_domains_or_lost_audit() {
    let package = official("selinux-policy-targeted");
    let base = SelinuxFacts {
        mode: "Enforcing".into(),
        permissive_domains: vec![],
        booleans_sha256: "a".repeat(64),
        loaded_modules_sha256: "b".repeat(64),
        policy_type: "targeted".into(),
        policy_version: "33".into(),
        avc_before: 0,
        avc_after: 0,
        lost_audit_records: 0,
        file_labels: vec![
            (
                "/usr/local/bin/aegis-client".into(),
                "system_u:object_r:aegis_client_exec_t:s0".into(),
            ),
            (
                "/usr/local/lib/aegis".into(),
                "system_u:object_r:aegis_client_lib_t:s0".into(),
            ),
            (
                "/var/lib/aegis-client".into(),
                "system_u:object_r:aegis_client_state_t:s0".into(),
            ),
            (
                "/etc/aegis/client".into(),
                "system_u:object_r:aegis_client_conf_t:s0".into(),
            ),
        ],
        process_domain: "system_u:system_r:aegis_client_t:s0".into(),
        loaded_policy_sha256: "c".repeat(64),
        runtime_probe_results: [
            "tun:pass",
            "netlink:pass",
            "broker:pass",
            "dns:pass",
            "ipv6:closed",
            "foreign-domain:denied",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    };
    verify_selinux(&base, &base, &package).unwrap();
    let mut unreviewed = base.clone();
    unreviewed.file_labels[0].1 = "system_u:object_r:bin_t:s0".into();
    assert!(verify_selinux(&unreviewed, &unreviewed, &package).is_err());
    let mut duplicate = base.clone();
    duplicate.file_labels.push(duplicate.file_labels[0].clone());
    assert!(verify_selinux(&duplicate, &duplicate, &package).is_err());
    for case in 0..7 {
        let mut changed = base.clone();
        match case {
            0 => changed.mode = "Permissive".into(),
            1 => changed.permissive_domains.push("aegis_client_t".into()),
            2 => changed.avc_after = 1,
            3 => changed.lost_audit_records = 1,
            4 => changed.runtime_probe_results.clear(),
            5 => changed.process_domain = "unconfined_service_t".into(),
            _ => changed.loaded_modules_sha256 = "d".repeat(64),
        }
        assert_eq!(
            verify_selinux(&changed, &base, &package),
            Err(Error::Selinux)
        );
    }
}

#[test]
fn database_cannot_be_selected_by_untrusted_path_or_symlink() {
    let root = tempfile::tempdir().unwrap();
    assert!(database::DatabaseLease::acquire(root.path(), &root.path().join(".rpm.lock")).is_err());
    let target = root.path().join("artifact");
    std::fs::write(&target, b"bytes").unwrap();
    assert_eq!(database::stable_bytes(&target, 5).unwrap(), b"bytes");
    assert!(database::stable_bytes(&target, 4).is_err());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&target, root.path().join("link")).unwrap();
        assert!(database::stable_bytes(&root.path().join("link"), 10).is_err());
    }
}

#[test]
#[ignore = "requires authenticated AlmaLinux package cache and gpg"]
fn signed_repository_metadata_rejects_tampering_and_stale_trust() {
    use aegis_rpm_policy::signature::{verify, TrustAnchor};
    let data = include_bytes!("fixtures/alma98/repomd.xml");
    let signature = include_bytes!("fixtures/alma98/repomd.xml.asc");
    let keys = std::fs::read(cache().join("keys.gpg")).unwrap();
    verify(signature, data, &keys, &TrustAnchor::alma98_snapshot()).unwrap();
    let mut altered = data.to_vec();
    let index = altered.iter().position(|b| *b == b'5').unwrap();
    altered[index] = b'6';
    assert!(verify(signature, &altered, &keys, &TrustAnchor::alma98_snapshot()).is_err());
    assert!(verify(b"unsigned", data, &keys, &TrustAnchor::alma98_snapshot()).is_err());
    let expired =
        TrustAnchor::from_authenticated_manifest(boot::ALMA_PRIMARY, &sha256(&keys), 0).unwrap();
    assert!(verify(signature, data, &keys, &expired).is_err());
}
