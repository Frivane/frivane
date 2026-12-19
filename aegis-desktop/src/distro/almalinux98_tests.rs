use super::*;

#[test]
fn exact_release_with_realistic_desktop_metadata() {
    for text in [
        "ID=almalinux\nVERSION_ID=9.8\n",
        "# official os-release\nNAME=\"AlmaLinux\"\nID=\"almalinux\"\nVERSION_ID=\"9.8\"\nID_LIKE=\"rhel centos fedora\"\n",
        "ID='almalinux'\r\nVERSION_ID='9.8'\r\nVARIANT_ID=workstation\r\n",
    ] {
        assert!(AlmaLinux98.matches(text), "{text:?}");
    }
}

#[test]
fn other_release_or_family_never_matches() {
    for text in [
        "",
        "ID=almalinux",
        "VERSION_ID=9.8",
        "ID=rocky\nID_LIKE=almalinux\nVERSION_ID=9.8",
        "ID=rhel\nVERSION_ID=9.8",
        "ID=almalinux\nVERSION_ID=9",
        "ID=almalinux\nVERSION_ID=9.80",
        "ID=almalinux\nVERSION_ID=9.8.1",
        "ID=almalinux\nVERSION_ID=9.7",
        "ID=almalinux\nVERSION_ID=10.2",
    ] {
        assert!(!AlmaLinux98.matches(text), "{text:?}");
    }
}

#[test]
fn ambiguous_or_executable_identity_is_refused() {
    for text in [
        "ID=almalinux\nID=almalinux\nVERSION_ID=9.8",
        "ID=almalinux\nVERSION_ID=9.8\nVERSION_ID=9.7",
        "ID=almalinux\nVERSION_ID=\"9.8'",
        "ID=almalinux\nVERSION_ID=\"9.8",
        "ID=almalinux\nVERSION_ID=9.8 # comment",
        "ID=almalinux\nVERSION_ID=$(echo 9.8)",
        "ID=almalinux\nVERSION_ID=9.8;true",
        "ID=almalinux\nVERSION_ID=\"9\\.8\"",
        "ID=almalinux\nVERSION_ID=9.8\nmalformed",
        "ID=almalinux\nVERSION_ID=9.8\nID=",
    ] {
        assert!(!AlmaLinux98.matches(text), "{text:?}");
    }
}

#[test]
fn package_identity_is_the_set11_x86_64_rpm() {
    assert_eq!(AlmaLinux98.id(), "almalinux98");
    assert!(matches!(AlmaLinux98.package_kind(), PackageKind::Rpm));
    assert_eq!(
        AlmaLinux98.client_package_file("x86_64"),
        "frivane-client-0.3.55-16411.el9.x86_64.rpm"
    );
    assert_eq!(
        AlmaLinux98.client_package_file("amd64"),
        AlmaLinux98.client_package_file("x86_64")
    );
    for arch in ["", "i686", "../x86_64"] {
        assert!(AlmaLinux98.client_package_file(arch).is_empty());
    }
}

#[test]
fn preparation_is_b02_without_laboratory_or_deb_policy() {
    let steps = AlmaLinux98.prepare_steps("/trusted/release");
    assert_eq!(steps.len(), 2);
    assert_eq!(
        steps[0].argv,
        [
            "/usr/bin/dnf",
            "-y",
            "--disablerepo=*",
            "remove",
            "cloud-init"
        ]
    );
    assert_eq!(
        steps[1].argv,
        [
            "/usr/bin/systemctl",
            "disable",
            "--now",
            "rpcbind.socket",
            "rpcbind.service"
        ]
    );
    assert!(!steps[0].needs_reboot_after);
    assert!(steps[1].needs_reboot_after);
    assert!(AlmaLinux98
        .after_reboot_checks("/trusted/release")
        .is_empty());
}

#[test]
fn package_path_is_one_operand_and_never_shell_source() {
    let pkg = "/trusted/release with spaces/$(touch forbidden).rpm";
    let steps = AlmaLinux98.install_client("/trusted/release", pkg);
    assert_eq!(
        steps[0].argv,
        [
            "/usr/bin/dnf",
            "-y",
            "--disablerepo=*",
            "install",
            "--",
            pkg
        ]
    );
    assert_eq!(steps[1].argv, ["/usr/bin/rpm", "-q", "aegis-client"]);
    assert_eq!(steps[2].argv, ["/usr/sbin/getenforce"]);
    assert_eq!(steps[3].argv, ["/usr/sbin/semodule", "--list-modules=full"]);
    assert!(steps.iter().all(|step| !step.needs_reboot_after));
}

#[test]
fn every_step_is_bounded_and_bilingual() {
    let mut steps = AlmaLinux98.prepare_steps("/trusted/release");
    steps.extend(AlmaLinux98.install_client("/trusted/release", "/trusted/client.rpm"));
    let mut ids = std::collections::BTreeSet::new();
    for step in steps {
        assert!(ids.insert(step.id));
        assert!(!step.title_en.is_empty() && !step.title_ru.is_empty());
        assert!((1..=300).contains(&step.timeout_s));
        assert!(step.argv[0].starts_with('/'));
    }
}

#[test]
fn refusal_text_preserves_boot_and_reboot_failures() {
    let refusals = AlmaLinux98.known_refusals();
    let keys: std::collections::BTreeSet<_> = refusals.iter().map(|(code, _)| *code).collect();
    assert_eq!(keys.len(), refusals.len());
    assert!(keys.contains("cloud_init_early_network_unverified"));
    assert!(keys.contains("cloud_init_disabled_profile_unproved"));
    assert!(keys.contains("cloud_init_switch_root_unverified"));
    assert!(keys.contains("reboot_required_kernel_changed"));
    assert!(refusals.iter().all(|(_, text)| !text.is_empty()));
}

#[test]
fn later_release_is_named_but_never_selected() {
    let text = "NAME=\"AlmaLinux\"\nID=\"almalinux\"\nVERSION_ID=\"9.9\"\n";
    assert!(!AlmaLinux98.matches(text));
    assert_eq!(unreviewed_later_release(text).as_deref(), Some("9.9"));
    let error = crate::distro::select(text).err().unwrap().to_string();
    assert!(error.contains("AlmaLinux 9.9"), "{error}");
    assert!(error.contains("reviewed for AlmaLinux 9.8 only"), "{error}");
    for other in [
        "ID=almalinux\nVERSION_ID=9.8",
        "ID=almalinux\nVERSION_ID=9.7",
        "ID=almalinux\nVERSION_ID=10.1",
        "ID=rocky\nVERSION_ID=9.9",
        "ID=almalinux\nID=almalinux\nVERSION_ID=9.9",
    ] {
        assert_eq!(unreviewed_later_release(other), None, "{other:?}");
    }
}
