use aegis_boot_policy::debian13::{self, boot, cloud, sources, Refusal};
use std::path::Path;

fn fixtures() -> Vec<sources::SourceFact> {
    sources::catalog()
        .files
        .iter()
        .filter(|pin| pin.package == "initramfs-tools-core")
        .map(|pin| sources::SourceFact {
            path: pin.path.clone(),
            package: pin.package.clone(),
            regular: true,
            uid: 0,
            gid: 0,
            mode: pin.mode,
            links: 1,
            stable: true,
            bytes: std::fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/debian13")
                    .join(pin.path.trim_start_matches('/')),
            )
            .unwrap(),
        })
        .collect()
}

fn absent() -> cloud::AbsenceFacts {
    cloud::AbsenceFacts {
        package: cloud::PackageState::Purged,
        prepared_boot: "11111111-1111-1111-1111-111111111111".into(),
        current_boot: "22222222-2222-2222-2222-222222222222".into(),
        pid1_boot: "22222222-2222-2222-2222-222222222222".into(),
        scanned_roots: cloud::SCAN_ROOTS.iter().map(|v| (*v).into()).collect(),
        absent_paths: cloud::ABSENT_PATHS.iter().map(|v| (*v).into()).collect(),
        residual_entries: vec![],
        scan_complete: true,
        pid1_inventory_complete: true,
        changed_during_read: false,
    }
}

#[test]
fn selection_never_routes_ubuntu_or_another_architecture_to_debian() {
    assert_eq!(
        debian13::select("debian", "13", "amd64"),
        Ok(debian13::PROFILE)
    );
    for (id, version, arch) in [
        ("ubuntu", "24.04", "amd64"),
        ("debian", "12", "amd64"),
        ("debian", "13.8", "amd64"),
        ("debian", "13", "arm64"),
        ("debian", "13", "x86_64"),
    ] {
        assert!(debian13::select(id, version, arch).is_err());
    }
}

#[test]
fn authentic_framework_texts_match_the_compiled_catalog() {
    sources::verify_packages(&sources::catalog().packages).unwrap();
    sources::verify_initramfs_sources(&fixtures()).unwrap();
}

#[test]
fn every_package_identity_field_is_bound() {
    let original = sources::catalog().packages;
    for index in 0..original.len() {
        for field in 0..4 {
            let mut changed = original.clone();
            let package = &mut changed[index];
            match field {
                0 => package.name.push('x'),
                1 => package.version.push('x'),
                2 => package.architecture = "arm64".into(),
                _ => package.sha256 = "0".repeat(64),
            }
            assert!(
                sources::verify_packages(&changed).is_err(),
                "{index}/{field}"
            );
        }
    }
}

#[test]
fn package_omission_addition_and_duplicate_refuse() {
    let mut packages = sources::catalog().packages;
    packages.pop();
    assert_eq!(
        sources::verify_packages(&packages),
        Err(Refusal::PackageSet)
    );
    let mut packages = sources::catalog().packages;
    packages.push(packages[0].clone());
    assert_eq!(
        sources::verify_packages(&packages),
        Err(Refusal::PackageSet)
    );
    let mut packages = sources::catalog().packages;
    packages[1] = packages[0].clone();
    assert_eq!(
        sources::verify_packages(&packages),
        Err(Refusal::PackageSet)
    );
}

#[test]
fn every_source_byte_substitution_refuses() {
    let original = fixtures();
    for index in 0..original.len() {
        let mut changed = original.clone();
        if changed[index].bytes.is_empty() {
            changed[index].bytes.push(0);
        } else {
            changed[index].bytes[0] ^= 1;
        }
        assert_eq!(
            sources::verify_initramfs_sources(&changed),
            Err(Refusal::SourceBytes),
            "{index}"
        );
    }
}

#[test]
fn every_source_metadata_substitution_refuses() {
    let original = fixtures();
    for index in 0..original.len() {
        for field in 0..8 {
            let mut changed = original.clone();
            let fact = &mut changed[index];
            match field {
                0 => fact.uid = 1,
                1 => fact.gid = 1,
                2 => fact.mode ^= 0o002,
                3 => fact.links = 2,
                4 => fact.regular = false,
                5 => fact.stable = false,
                6 => fact.path.push('x'),
                _ => fact.package.push('x'),
            }
            assert!(
                sources::verify_initramfs_sources(&changed).is_err(),
                "{index}/{field}"
            );
        }
    }
}

#[test]
fn source_omission_addition_duplicate_and_truncation_refuse() {
    let original = fixtures();
    for index in 0..original.len() {
        let mut missing = original.clone();
        missing.remove(index);
        assert_eq!(
            sources::verify_initramfs_sources(&missing),
            Err(Refusal::SourceSet)
        );
        let mut truncated = original.clone();
        truncated[index].bytes.push(0);
        assert_eq!(
            sources::verify_initramfs_sources(&truncated),
            Err(Refusal::SourceBytes)
        );
    }
    let mut added = original.clone();
    added.push(original[0].clone());
    assert_eq!(
        sources::verify_initramfs_sources(&added),
        Err(Refusal::SourceSet)
    );
    let mut duplicate = original.clone();
    duplicate[1] = original[0].clone();
    assert_eq!(
        sources::verify_initramfs_sources(&duplicate),
        Err(Refusal::SourceSet)
    );
}

#[test]
fn purge_requires_changed_boot_and_complete_inventory() {
    let facts = absent();
    assert_eq!(
        cloud::qualify_absence(&facts).unwrap().boot_id(),
        facts.current_boot
    );
    let mut changed = facts.clone();
    changed.current_boot = facts.prepared_boot.clone();
    assert_eq!(cloud::qualify_absence(&changed), Err(Refusal::BootIdentity));
    let mut changed = facts.clone();
    changed.pid1_boot = facts.prepared_boot;
    assert_eq!(cloud::qualify_absence(&changed), Err(Refusal::BootIdentity));
    for invalid in [
        "",
        "00000000-0000-0000-0000-000000000000",
        "bad",
        "/tmp/boot",
    ] {
        let mut changed = absent();
        changed.current_boot = invalid.into();
        changed.pid1_boot = invalid.into();
        assert_eq!(cloud::qualify_absence(&changed), Err(Refusal::BootIdentity));
    }
}

#[test]
fn installed_cloud_and_config_residue_never_borrow_marker_permission() {
    for state in [
        cloud::PackageState::Installed,
        cloud::PackageState::ConfigFiles,
        cloud::PackageState::Unknown,
    ] {
        let mut facts = absent();
        facts.package = state;
        assert_eq!(
            cloud::qualify_absence(&facts),
            Err(Refusal::CloudPackagePresent)
        );
    }
}

#[test]
fn each_missing_cloud_scan_root_refuses() {
    for index in 0..cloud::SCAN_ROOTS.len() {
        let mut facts = absent();
        facts.scanned_roots.remove(index);
        assert_eq!(cloud::qualify_absence(&facts), Err(Refusal::CloudInventory));
    }
    let mut facts = absent();
    facts.scanned_roots.push(cloud::SCAN_ROOTS[0].into());
    assert_eq!(cloud::qualify_absence(&facts), Err(Refusal::CloudInventory));
}

#[test]
fn each_missing_cloud_absence_fact_refuses() {
    for index in 0..cloud::ABSENT_PATHS.len() {
        let mut facts = absent();
        facts.absent_paths.remove(index);
        assert_eq!(cloud::qualify_absence(&facts), Err(Refusal::CloudInventory));
    }
    let mut facts = absent();
    facts.absent_paths[0] = facts.absent_paths[1].clone();
    assert_eq!(cloud::qualify_absence(&facts), Err(Refusal::CloudInventory));
}

#[test]
fn cloud_unknown_scan_error_pid1_error_and_race_refuse() {
    for field in 0..3 {
        let mut facts = absent();
        match field {
            0 => facts.scan_complete = false,
            1 => facts.pid1_inventory_complete = false,
            _ => facts.changed_during_read = true,
        }
        assert_eq!(cloud::qualify_absence(&facts), Err(Refusal::CloudInventory));
    }
    let mut facts = absent();
    facts.scanned_roots.push("/unscanned".into());
    assert_eq!(cloud::qualify_absence(&facts), Err(Refusal::CloudInventory));
}

#[test]
fn each_cloud_entry_point_and_owner_residue_refuses() {
    for entry in [
        "cloud-init.service",
        "cloud-final.service",
        "ds-identify",
        "hook-hotplug",
        "cloud-init-generator",
        "10-cloud-init.conf",
        "cloud-init.target.wants",
        "aegis-preparation",
        "cloud-init-process",
    ] {
        let mut facts = absent();
        facts.residual_entries.push(entry.into());
        assert_eq!(cloud::qualify_absence(&facts), Err(Refusal::CloudResidue));
    }
}

fn boot_fixtures() -> (Vec<u8>, Vec<u8>) {
    let facts = fixtures();
    let read = |suffix: &str| {
        facts
            .iter()
            .find(|f| f.path == format!("/usr/share/initramfs-tools/{suffix}"))
            .unwrap()
            .bytes
            .clone()
    };
    (read("init"), read("scripts/functions"))
}

#[test]
fn parent_init_holds_before_stock_parser_and_switch_root() {
    let (init, functions) = boot_fixtures();
    let result = boot::prepare_init(&init, &functions, &"a".repeat(64)).unwrap();
    let text = String::from_utf8(result.bytes).unwrap();
    assert!(
        text.find("initrd-cmdline-classic.sh").unwrap()
            < text.find("for x in $(cat /proc/cmdline)").unwrap()
    );
    assert!(text.find("initrd-cloud-classic.sh").unwrap() < text.find("exec run-init ").unwrap());
    assert!(!text.contains("\n. /scripts/nfs\n"));
    assert!(!text.contains("\nnfs_bottom\n"));
    assert!(text.contains("while :; do /bin/sleep 3600 || :; done"));
    assert_eq!(result.generation, "a".repeat(64));
    let ordinary = String::from_utf8(init).unwrap();
    assert!(!ordinary.contains("aegis_debian13_hold"));
    assert!(!ordinary.contains("gate-late"));
    assert!(!ordinary.contains("while :; do /bin/sleep"));
}

#[test]
fn modified_parent_functions_and_anchor_substitutions_refuse() {
    let (init, functions) = boot_fixtures();
    for suffix in [
        b"\n# changed\n".as_slice(),
        b"\nrun_scripts /scripts/init-bottom\n",
        b"\nexec run-init replacement\n",
    ] {
        let mut changed = init.clone();
        changed.extend_from_slice(suffix);
        assert!(boot::prepare_init(&changed, &functions, &"a".repeat(64)).is_err());
    }
    let mut changed = functions.clone();
    changed[0] ^= 1;
    assert_eq!(
        boot::prepare_init(&init, &changed, &"a".repeat(64)),
        Err(Refusal::SourceBytes)
    );
    for generation in ["", "abc", &"g".repeat(64), &"A".repeat(64), "$(id)"] {
        assert_eq!(
            boot::prepare_init(&init, &functions, generation),
            Err(Refusal::BootIdentity)
        );
    }
}

#[test]
fn source_qualification_never_authorizes_installed_boot() {
    assert_eq!(debian13::MISSING_FACTS.len(), 6);
    assert_eq!(
        debian13::installed_admission(),
        Err(Refusal::InstalledFactsMissing)
    );
}

#[test]
#[cfg(unix)]
fn generated_parent_has_valid_posix_shell_syntax_without_execution() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let (init, functions) = boot_fixtures();
    let result = boot::prepare_init(&init, &functions, &"a".repeat(64)).unwrap();
    let mut child = Command::new("/bin/sh")
        .arg("-n")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&result.bytes)
        .unwrap();
    assert!(child.wait().unwrap().success());
}

#[test]
fn parent_clears_loader_environment_before_each_gate() {
    let (init, functions) = boot_fixtures();
    let result = boot::prepare_init(&init, &functions, &"a".repeat(64)).unwrap();
    let text = String::from_utf8(result.bytes).unwrap();
    let unset: Vec<_> = text
        .lines()
        .filter(|line| line.starts_with("unset BASHOPTS "))
        .collect();
    assert_eq!(unset.len(), 2);
    for variable in [
        "LD_PRELOAD",
        "LD_AUDIT",
        "LD_CONFIG_FILE",
        "LD_DEBUG_OUTPUT",
        "GCONV_PATH",
        "LOCPATH",
        "NLSPATH",
        "BASH_ENV",
        "ENV",
        "GLIBC_TUNABLES",
    ] {
        assert!(unset
            .iter()
            .all(|line| line.split_whitespace().any(|word| word == variable)));
    }
    assert!(text.find("unset BASHOPTS ").unwrap() < text.find("/usr/bin/bash -p").unwrap());
}

#[test]
fn installed_framework_qualification_never_requires_or_borrows_cloud_sources() {
    let core = fixtures();
    sources::verify_initramfs_sources(&core).unwrap();
    let mut all = core.clone();
    let mut cloud = core[0].clone();
    cloud.package = "cloud-init".into();
    cloud.path = "/usr/lib/cloud-init/synthetic".into();
    cloud.bytes = b"synthetic cloud source".to_vec();
    all.push(cloud.clone());
    assert_eq!(
        sources::verify_initramfs_sources(&all),
        Err(Refusal::SourceSet)
    );
    for index in 0..core.len() {
        let mut missing = core.clone();
        missing.remove(index);
        assert_eq!(
            sources::verify_initramfs_sources(&missing),
            Err(Refusal::SourceSet)
        );
    }
    let mut replaced = core.clone();
    replaced[0] = cloud;
    assert_eq!(
        sources::verify_initramfs_sources(&replaced),
        Err(Refusal::SourceSet)
    );
}
