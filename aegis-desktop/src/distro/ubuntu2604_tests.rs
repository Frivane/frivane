use super::*;

#[test]
fn exact_os_release_values_accept_standard_quoting() {
    for input in [
        "ID=ubuntu\nVERSION_ID=26.04\n",
        "ID=\"ubuntu\"\nVERSION_ID=\"26.04\"\n",
        "ID='ubuntu'\nVERSION_ID='26.04'\n",
        "# Desktop image\nNAME=\"Ubuntu 26.04.1 LTS\"\nID=ubuntu\nVERSION_ID=26.04\nID_LIKE=debian\n",
        "\r\n ID = ubuntu \r\n VERSION_ID = \"26.04\" \r\n",
    ] {
        assert!(Ubuntu2604.matches(input), "{input:?}");
    }
    assert_eq!(Ubuntu2604.id(), "ubuntu2604");
    assert!(matches!(Ubuntu2604.package_kind(), PackageKind::Deb));
}

#[test]
fn lookalikes_missing_fields_and_shell_values_refuse() {
    for input in [
        "",
        "ID=ubuntu",
        "VERSION_ID=26.04",
        "ID_LIKE=ubuntu\nVERSION_ID=26.04",
        "ID=Ubuntu\nVERSION_ID=26.04",
        "ID=linuxmint\nID_LIKE=ubuntu\nVERSION_ID=26.04",
        "ID=ubuntu-core\nVERSION_ID=26.04",
        "ID=debian\nVERSION_ID=26.04",
        "ID=ubuntu\nVERSION_ID=24.04",
        "ID=ubuntu\nVERSION_ID=26.04.1",
        "ID=ubuntu\nVERSION_ID=26.4",
        "ID=ubuntu\nVERSION_ID=26.04-dev",
        "ID=ubuntu\nVERSION_ID=\"26.04 \"",
        "ID=\" ubuntu\"\nVERSION_ID=26.04",
        "ID=ubuntu\nVERSION_ID=26.04 # comment",
        "ID=ubuntu;true\nVERSION_ID=26.04",
        "ID=\"ub\"untu\nVERSION_ID=26.04",
        "ID='ub'untu\nVERSION_ID=26.04",
        "ID=ubuntu\nVERSION_ID=\"26.04",
        "ID=ubuntu\nVERSION_ID='26.04",
        "ID=ubuntu\nVERSION_ID=$(printf 26.04)",
        "ID=ubuntu\nVERSION_ID=\"${VERSION}\"",
        "ID=ubuntu\nVERSION_ID=`printf 26.04`",
        "export ID=ubuntu\nVERSION_ID=26.04",
        "ID=ubuntu\nVERSION_ID=26.04\0",
        "ID=ubuntu\nVERSION_ID=\"26.04\\\"",
    ] {
        assert!(!Ubuntu2604.matches(input), "{input:?}");
    }
}

#[test]
fn ambiguous_duplicate_fields_refuse_even_if_the_last_value_matches() {
    for input in [
        "ID=ubuntu\nID=ubuntu\nVERSION_ID=26.04",
        "ID=debian\nID=ubuntu\nVERSION_ID=26.04",
        "ID=ubuntu\nVERSION_ID=24.04\nVERSION_ID=26.04",
        "ID=ubuntu\nVERSION_ID=26.04\nVERSION_ID=26.04",
        "ID=ubuntu\nVERSION_ID=26.04\nID=\"unterminated",
    ] {
        assert!(!Ubuntu2604.matches(input), "{input:?}");
    }
}

#[test]
fn release_pins_and_architecture_do_not_silently_fall_back() {
    for arch in ["x86_64", "amd64"] {
        assert_eq!(
            Ubuntu2604.client_package_file(arch),
            "frivane-client_0.3.55-16411_amd64.deb"
        );
    }
    for arch in ["", "i386", "x86_64-linux-gnu", "AMD64", "../amd64"] {
        assert!(Ubuntu2604.client_package_file(arch).is_empty());
    }
}

fn command(step: &Step) -> Vec<&str> {
    step.argv.iter().map(String::as_str).collect()
}

#[test]
fn preparation_checks_both_existing_file_and_dangling_link_before_install() {
    let steps = Ubuntu2604.prepare_steps("/trusted/release");
    assert_eq!(
        steps.iter().map(|s| s.id).collect::<Vec<_>>(),
        [
            "pause-updates",
            "marker-absent",
            "marker-not-symlink",
            "cloud-directory",
            "disable-cloud-init",
        ]
    );
    assert_eq!(
        command(&steps[0]),
        [
            "/usr/bin/systemctl",
            "disable",
            "--now",
            "apt-daily.timer",
            "apt-daily-upgrade.timer"
        ]
    );
    assert_eq!(
        command(&steps[1]),
        ["/usr/bin/test", "!", "-e", "/etc/cloud/cloud-init.disabled"]
    );
    assert_eq!(
        command(&steps[2]),
        ["/usr/bin/test", "!", "-L", "/etc/cloud/cloud-init.disabled"]
    );
    assert_eq!(
        command(&steps[4]),
        [
            "/usr/bin/install",
            "-o",
            "root",
            "-g",
            "root",
            "-m",
            "0644",
            "/dev/null",
            "/etc/cloud/cloud-init.disabled"
        ]
    );
    assert_eq!(steps.iter().filter(|s| s.needs_reboot_after).count(), 1);
    assert!(steps.last().unwrap().needs_reboot_after);
}

#[test]
fn continuation_rebuilds_ordinary_images_then_applies_dracut_before_boot_verify() {
    let steps = Ubuntu2604.after_reboot_checks("/trusted/release/");
    assert_eq!(
        steps.iter().map(|s| s.id).collect::<Vec<_>>(),
        [
            "prepare-cloud",
            "rebuild-ordinary-initrd",
            "detect-root",
            "apply-dracut",
            "verify-boot",
        ]
    );
    assert_eq!(
        command(&steps[0]),
        [
            "/bin/bash",
            "/trusted/release/install.sh",
            "initrd-policy",
            "prepare-cloud",
            "--opt-in"
        ]
    );
    assert_eq!(
        command(&steps[1]),
        ["/usr/sbin/update-initramfs", "-u", "-k", "all"]
    );
    assert_eq!(
        command(&steps[3]),
        [
            "/bin/bash",
            "/trusted/release/install.sh",
            "initrd-policy",
            "apply",
            "--backend",
            "dracut",
            "--opt-in"
        ]
    );
    assert_eq!(
        command(&steps[4]),
        [
            "/bin/bash",
            "/trusted/release/install.sh",
            "initrd-policy",
            "verify",
            "--boot"
        ]
    );
    assert_eq!(steps.iter().filter(|s| s.needs_reboot_after).count(), 1);
    assert!(steps[3].needs_reboot_after);
    assert!(!steps[4].needs_reboot_after);
}

#[test]
fn paths_are_single_arguments_and_package_option_boundary_is_explicit() {
    let rel = "/trusted/a release;$(untrusted)";
    let steps = Ubuntu2604.after_reboot_checks(rel);
    assert_eq!(steps[0].argv[1], format!("{rel}/install.sh"));
    let pkg = "/trusted/a package;$(untrusted).deb";
    let install = Ubuntu2604.install_client(rel, pkg);
    assert_eq!(install.len(), 1);
    assert_eq!(
        command(&install[0]),
        ["/usr/bin/dpkg", "--install", "--", pkg]
    );
    assert!(!install[0].needs_reboot_after);
}

#[test]
fn all_steps_are_bounded_localized_unique_and_use_fixed_executables() {
    let steps: Vec<Step> = Ubuntu2604
        .prepare_steps("/trusted/release")
        .into_iter()
        .chain(Ubuntu2604.after_reboot_checks("/trusted/release"))
        .chain(Ubuntu2604.install_client("/trusted/release", "/trusted/client.deb"))
        .collect();
    let mut ids = std::collections::BTreeSet::new();
    for s in &steps {
        assert!(ids.insert(s.id));
        assert!(!s.title_en.is_empty() && !s.title_ru.is_empty());
        assert!((1..=1000).contains(&s.timeout_s));
        assert!(matches!(
            s.argv[0].as_str(),
            "/usr/bin/systemctl"
                | "/usr/bin/test"
                | "/usr/bin/install"
                | "/bin/bash"
                | "/usr/sbin/update-initramfs"
                | "/usr/bin/dpkg"
        ));
        assert!(!s.argv.iter().any(|a| matches!(
            a.as_str(),
            "-c" | "--force"
                | "--force-all"
                | "classic"
                | "prepare-classic"
                | "redeem"
                | "full-wide-tun"
        )));
    }
    assert_eq!(steps.iter().filter(|s| s.needs_reboot_after).count(), 2);
}

#[test]
fn refusal_explanations_are_unique_and_do_not_admit_unsupported_profiles() {
    let refusals = Ubuntu2604.known_refusals();
    let mut codes = std::collections::BTreeSet::new();
    for (code, explanation) in refusals {
        assert!(codes.insert(*code));
        assert!(explanation.len() >= 40);
        assert!(!explanation.contains("ignore"));
    }
    for code in [
        "cloud_init_early_network_unverified",
        "cloud_init_disabled_profile_unproved",
        "cloud_init_switch_root_unverified",
        "debian_dracut_boot_profile_unreviewed",
        "owned_boot_package_unreviewed",
        "owned_boot_profile_unproved",
        "owned_boot_read_failed",
    ] {
        assert!(codes.contains(code));
    }
}

#[test]
fn deb_control_requires_the_exact_client_and_system_gui_authorization_packages() {
    let control =
        crate::distro::package::deb_control("ubuntu2604", "amd64", "0.3.55-16411").unwrap();
    for field in [
        "Package: frivane-desktop",
        "Version: 0.3.55-16411",
        "Architecture: amd64",
        "Maintainer: degree team <degree-team@users.noreply.github.com>",
    ] {
        assert!(control.lines().any(|line| line == field));
    }
    let deps = control
        .lines()
        .find_map(|line| line.strip_prefix("Depends: "))
        .unwrap();
    for dep in [
        "frivane-client (= 0.3.55-16411)",
        "zenity",
        "pkexec | policykit-1",
    ] {
        assert!(deps.split(", ").any(|actual| actual == dep));
    }
    assert!(control.contains("Ubuntu 26.04"));
}
