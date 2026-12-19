use super::*;

#[test]
fn official_gnome_release_is_matched_without_a_shell() {
    let text = "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\nVERSION=\"13 (trixie)\"\nVERSION_CODENAME=trixie\nDEBIAN_VERSION_FULL=13.2\nID=debian\nHOME_URL=\"https://www.debian.org/\"\n";
    assert!(Debian13.matches(text));
    assert!(Debian13.matches("# comment\n\n ID='debian'\nVERSION_ID='13'\n"));
    assert!(Debian13.matches("VERSION_ID=13\r\nID=debian\r\n"));
}

#[test]
fn rejects_other_releases_and_derivatives() {
    for text in [
        "",
        "ID=debian",
        "VERSION_ID=13",
        "ID=debian\nVERSION_ID=12",
        "ID=debian\nVERSION_ID=13.1",
        "ID=debian\nVERSION_ID=130",
        "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=13",
        "ID=DEBIAN\nVERSION_ID=13",
        "ID_LIKE=debian\nVERSION_ID=13",
    ] {
        assert!(!Debian13.matches(text), "{text:?}");
    }
}

#[test]
fn rejects_ambiguous_or_executable_release_data() {
    for extra in [
        "ID=debian",
        "VERSION_ID=13",
        "BROKEN",
        "ID =debian",
        "2ID=x",
        "NAME=\"unfinished",
        "NAME='unfinished",
        "NAME=two words",
        "NAME=\"$(id)\"",
        "NAME=`id`",
        "NAME=\"x\"trailing",
        "NAME=\"x\\q\"",
        "NAME=\"x\0y\"",
    ] {
        let text = format!("ID=debian\nVERSION_ID=13\n{extra}\n");
        assert!(!Debian13.matches(&text), "{extra:?}");
    }
}

#[test]
fn escaped_metadata_does_not_execute_or_change_selection() {
    assert!(Debian13.matches("ID=debian\nVERSION_ID=13\nNAME=\"a\\\"b\\\\c\\$d\\`e\"\n"));
    assert!(!Debian13.matches("ID=\"debian\\$\"\nVERSION_ID=13\n"));
}

#[test]
fn selects_only_the_qualified_set11_architecture() {
    assert_eq!(Debian13.id(), "debian13");
    assert!(matches!(Debian13.package_kind(), PackageKind::Deb));
    for arch in ["amd64", "x86_64"] {
        assert_eq!(
            Debian13.client_package_file(arch),
            "frivane-client_0.3.55-16411_amd64.deb"
        );
    }
    for arch in ["", "i386", "x86_64;id"] {
        assert!(Debian13.client_package_file(arch).is_empty());
    }
}

#[test]
fn debian_preparation_is_detect_apply_and_requires_a_reboot() {
    let steps = Debian13.prepare_steps("/trusted/aegis-release");
    assert_eq!(steps.len(), 3);
    assert_eq!(steps[0].id, "package-reboot");
    assert_eq!(steps[0].argv, ["/usr/bin/true"]);
    assert!(steps[0].needs_reboot_after);
    assert_eq!(
        steps[1].argv,
        [
            "/bin/bash",
            "/trusted/aegis-release/install.sh",
            "initrd-policy",
            "detect"
        ]
    );
    assert!(!steps[1].needs_reboot_after);
    assert_eq!(
        steps[2].argv,
        [
            "/bin/bash",
            "/trusted/aegis-release/install.sh",
            "initrd-policy",
            "apply",
            "--backend",
            "classic",
            "--opt-in"
        ]
    );
    assert!(steps[2].needs_reboot_after);
    assert!(steps.iter().skip(1).all(|s| s.timeout_s >= 900));
}

#[test]
fn boot_verification_is_a_separate_post_reboot_phase() {
    let steps = Debian13.after_reboot_checks("/trusted/aegis-release");
    assert_eq!(steps.len(), 1);
    assert_eq!(
        steps[0].argv,
        [
            "/bin/bash",
            "/trusted/aegis-release/install.sh",
            "initrd-policy",
            "verify",
            "--boot"
        ]
    );
    assert!(!steps[0].needs_reboot_after);
}

#[test]
fn client_install_is_passive_dpkg_without_network_or_enrollment() {
    let package = "/trusted/aegis-release/packages/frivane-client_0.3.55-16411_amd64.deb";
    let steps = Debian13.install_client("/trusted/aegis-release", package);
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0].argv, ["/usr/bin/dpkg", "--install", "--", package]);
    assert!(!steps[0].needs_reboot_after);
    assert_eq!(steps[0].timeout_s, 300);
}

#[test]
fn paths_are_single_arguments_even_with_shell_metacharacters() {
    let root = "/trusted/release dir;$(id)";
    assert_eq!(
        Debian13.prepare_steps(root)[1].argv[1],
        format!("{root}/install.sh")
    );
    let package = "/trusted/client $(id); x.deb";
    assert_eq!(Debian13.install_client(root, package)[0].argv[3], package);
}

#[test]
fn invalid_release_roots_never_reach_the_installer() {
    for root in [
        "",
        "relative",
        "--help",
        "/trusted/../other",
        "/trusted/./release",
        "/bad\0root",
        "/bad\nroot",
    ] {
        for steps in [
            Debian13.prepare_steps(root),
            Debian13.after_reboot_checks(root),
            Debian13.install_client(root, "/client.deb"),
        ] {
            assert_eq!(steps.len(), 1);
            assert_eq!(steps[0].id, "invalid_release_root");
            assert_eq!(steps[0].argv, ["/usr/bin/false"]);
            assert!(!steps[0].needs_reboot_after);
        }
    }
}

#[test]
fn step_labels_and_identifiers_are_complete_and_unique() {
    let steps: Vec<_> = Debian13
        .prepare_steps("/release")
        .into_iter()
        .chain(Debian13.after_reboot_checks("/release"))
        .chain(Debian13.install_client("/release", "/client.deb"))
        .collect();
    let mut ids = std::collections::BTreeSet::new();
    for step in steps {
        assert!(ids.insert(step.id));
        assert!(!step.title_en.is_empty());
        assert!(!step.title_ru.is_empty());
        assert!(step.timeout_s > 0);
    }
}

#[test]
fn refusal_explanations_preserve_specific_upstream_failures() {
    let refusals = Debian13.known_refusals();
    let mut codes = std::collections::BTreeSet::new();
    for (code, message) in refusals {
        assert!(codes.insert(code));
        assert!(!message.is_empty());
    }
    for required in [
        "cloud_init_present",
        "framework_inventory_unreviewed",
        "package_unreviewed",
        "policy_reboot_after_purge_required",
        "policy_reboot_required",
        "policy_boot_identity",
        "unsupported_platform",
    ] {
        assert!(refusals.iter().any(|(code, _)| *code == required));
    }
}
