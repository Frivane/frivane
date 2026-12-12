use aegis_desktop::distro::{plan, plan_hash, select, PackageKind};

#[test]
fn registry_selects_exact_versions_and_rejects_other_systems() {
    for (id, version, expected, kind) in [
        ("ubuntu", "24.04", "ubuntu2404", PackageKind::Deb),
        ("ubuntu", "26.04", "ubuntu2604", PackageKind::Deb),
        ("debian", "13", "debian13", PackageKind::Deb),
        ("almalinux", "9.8", "almalinux98", PackageKind::Rpm),
    ] {
        let text = format!("ID={id}\nVERSION_ID=\"{version}\"\n");
        let distro = select(&text).unwrap();
        assert_eq!(distro.id(), expected);
        assert_eq!(distro.package_kind(), kind);
        assert!(select(&format!("{text}ID={id}\n")).is_err());
        for arch in ["x86_64", "aarch64"] {
            let p = plan(distro, "/verified/release", arch).unwrap();
            assert!(!p.is_empty());
            assert_eq!(plan_hash(&p).len(), 64);
            let other = plan(distro, "/different/release", arch).unwrap();
            if expected != "almalinux98" {
                assert_ne!(plan_hash(&p), plan_hash(&other));
            }
            assert!(distro
                .client_package_file(arch)
                .contains(if arch == "x86_64" {
                    if kind == PackageKind::Deb {
                        "amd64"
                    } else {
                        arch
                    }
                } else if kind == PackageKind::Deb {
                    "arm64"
                } else {
                    arch
                }));
        }
        assert!(plan(distro, "/verified/release", "i686").is_err());
    }
    for text in [
        "ID=ubuntu\nVERSION_ID=25.10",
        "ID=debian\nVERSION_ID=12",
        "ID=almalinux\nVERSION_ID=9.7",
        "ID=fedora\nVERSION_ID=44",
        "",
    ] {
        assert!(select(text).is_err());
    }
}

#[test]
fn ubuntu26_keeps_both_reboots_and_common_enrollment_outside_the_module() {
    let distro = select("ID=ubuntu\nVERSION_ID=26.04").unwrap();
    let p = plan(distro, "/verified/release", "x86_64").unwrap();
    let reboots: Vec<_> = p
        .iter()
        .filter(|s| s.needs_reboot_after)
        .map(|s| s.id)
        .collect();
    assert_eq!(reboots, ["disable-cloud-init", "apply-dracut"]);
    let applied = p.iter().position(|s| s.id == "apply-dracut").unwrap();
    assert_eq!(p[applied + 1].id, "verify-boot");
    for step in p {
        assert!(!step.argv.iter().any(|a| matches!(
            a.as_str(),
            "redeem" | "prepare" | "--assess-only" | "--invitation-file"
        )));
    }
}

#[test]
fn debian_prerequisites_do_not_make_ubuntu_require_a_newer_nftables() {
    for arch in ["amd64", "arm64"] {
        let d =
            aegis_desktop::distro::package::deb_control("debian13", arch, "0.3.52-16411").unwrap();
        assert!(d.contains("nftables (>= 1.1.3), libnftables1 (>= 1.1.3)"));
        for distro in ["ubuntu2404", "ubuntu2604"] {
            let u =
                aegis_desktop::distro::package::deb_control(distro, arch, "0.3.52-16411").unwrap();
            assert!(!u.contains("nftables (>= 1.1.3)"));
        }
    }
}
