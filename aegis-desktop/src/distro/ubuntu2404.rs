//! Ubuntu 24.04 classic preparation, with one mandatory reboot checkpoint.
use super::{Distro, PackageKind, Step};

pub struct Ubuntu2404;

impl Distro for Ubuntu2404 {
    fn id(&self) -> &'static str {
        "ubuntu2404"
    }
    fn matches(&self, text: &str) -> bool {
        // Debian's literal parser also rejects duplicate and malformed fields.
        super::debian13::matches_identity(text, "ubuntu", "24.04")
    }
    fn package_kind(&self) -> PackageKind {
        PackageKind::Deb
    }
    fn client_package_file(&self, arch: &str) -> String {
        match arch {
            "amd64" | "x86_64" => "frivane-client_0.3.55-16411_amd64.deb".into(),
            "arm64" | "aarch64" => "frivane-client_0.3.55-16411_arm64.deb".into(),
            _ => String::new(),
        }
    }
    fn prepare_steps(&self, rel: &str) -> Vec<Step> {
        vec![
            policy(rel, "prepare-cloud", &["prepare-cloud", "--opt-in"], false),
            policy(rel, "detect", &["detect"], false),
            policy(
                rel,
                "prepare-classic",
                &["prepare-classic", "--opt-in"],
                false,
            ),
            policy(
                rel,
                "apply-classic",
                &["apply", "--backend", "classic", "--opt-in"],
                true,
            ),
        ]
    }
    fn after_reboot_checks(&self, rel: &str) -> Vec<Step> {
        vec![policy(rel, "verify-boot", &["verify", "--boot"], false)]
    }
    fn install_client(&self, rel: &str, pkg: &str) -> Vec<Step> {
        super::debian13::Debian13.install_client(rel, pkg)
    }
    fn known_refusals(&self) -> &'static [(&'static str, &'static str)] {
        &[
            (
                "cloud_init_disabled_profile_unproved",
                "Cloud-init does not match the reviewed boot profile. Preserve the refusal.",
            ),
            (
                "owned_boot_package_unreviewed",
                "Boot packages differ from the reviewed versions. Preserve the refusal.",
            ),
        ]
    }
}

fn policy(rel: &str, id: &'static str, args: &[&str], reboot: bool) -> Step {
    let mut argv = vec![
        "/bin/bash".into(),
        format!("{rel}/install.sh"),
        "initrd-policy".into(),
    ];
    argv.extend(args.iter().map(|s| (*s).into()));
    Step {
        id,
        title_en: "Prepare and verify boot-time protection",
        title_ru: "Подготовить и проверить защиту загрузки",
        argv,
        timeout_s: 1000,
        needs_reboot_after: reboot,
    }
}
