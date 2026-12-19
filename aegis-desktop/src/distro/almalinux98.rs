//! AlmaLinux 9.8 commands from release-set 11 B-02, without laboratory setup.
use super::{Distro, PackageKind, Step};

pub struct AlmaLinux98;

impl Distro for AlmaLinux98 {
    fn id(&self) -> &'static str {
        "almalinux98"
    }

    fn matches(&self, os_release: &str) -> bool {
        // Never execute os-release as shell input. Ambiguous identifying fields
        // and malformed values must not select privileged distribution steps.
        let mut id = None;
        let mut version = None;
        for line in os_release.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, raw)) = line.split_once('=') else {
                return false;
            };
            let destination = match key {
                "ID" => &mut id,
                "VERSION_ID" => &mut version,
                _ => continue,
            };
            if destination.is_some() {
                return false;
            }
            let Some(value) = literal(raw) else {
                return false;
            };
            *destination = Some(value);
        }
        id == Some("almalinux") && version == Some("9.8")
    }

    fn package_kind(&self) -> PackageKind {
        PackageKind::Rpm
    }

    fn client_package_file(&self, arch: &str) -> String {
        // Never substitute a package for a different architecture.
        match arch {
            "x86_64" | "amd64" => "frivane-client-0.3.55-16411.el9.x86_64.rpm".into(),
            "aarch64" | "arm64" => "frivane-client-0.3.55-16411.el9.aarch64.rpm".into(),
            _ => String::new(),
        }
    }

    fn prepare_steps(&self, _rel: &str) -> Vec<Step> {
        vec![
            step(
                "alma-remove-cloud-init",
                "Remove cloud-init before full-device protection",
                "Удалить cloud-init перед защитой всего устройства",
                &[
                    "/usr/bin/dnf",
                    "-y",
                    "--disablerepo=*",
                    "remove",
                    "cloud-init",
                ],
                300,
                false,
            ),
            step(
                "alma-stop-rpcbind",
                "Disable the portmapper, then restart the computer",
                "Отключить portmapper, затем перезагрузить компьютер",
                &[
                    "/usr/bin/systemctl",
                    "disable",
                    "--now",
                    "rpcbind.socket",
                    "rpcbind.service",
                ],
                60,
                true,
            ),
        ]
    }

    fn after_reboot_checks(&self, _rel: &str) -> Vec<Step> {
        // B-02 apply_policy() explicitly skips RPM: Alma has no owned DEB
        // initrd-policy backend. The shared installer performs boot admission.
        // Do not present a DEB verify --boot or a metadata query as RPM proof.
        Vec::new()
    }

    fn install_client(&self, _rel: &str, pkg: &str) -> Vec<Step> {
        vec![
            step(
                "alma-install-client",
                "Install the verified client RPM",
                "Установить проверенный RPM клиента",
                &[
                    "/usr/bin/dnf",
                    "-y",
                    "--disablerepo=*",
                    "install",
                    "--",
                    pkg,
                ],
                300,
                false,
            ),
            step(
                "alma-query-client",
                "Record the installed client version",
                "Записать установленную версию клиента",
                &["/usr/bin/rpm", "-q", "aegis-client"],
                30,
                false,
            ),
            step(
                "alma-selinux-mode",
                "Record SELinux mode",
                "Записать режим SELinux",
                &["/usr/sbin/getenforce"],
                30,
                false,
            ),
            step(
                "alma-selinux-modules",
                "Record the installed SELinux modules",
                "Записать установленные модули SELinux",
                &["/usr/sbin/semodule", "--list-modules=full"],
                60,
                false,
            ),
        ]
    }

    fn known_refusals(&self) -> &'static [(&'static str, &'static str)] {
        &[
            (
                "cloud_init_early_network_unverified",
                "Cloud-init can start networking before protection. Remove it and reboot; do not bypass this refusal.",
            ),
            (
                "cloud_init_disabled_profile_unproved",
                "A cloud-init disable marker does not prove a reviewed AlmaLinux boot profile. Remove cloud-init and reboot.",
            ),
            (
                "cloud_init_switch_root_unverified",
                "The reviewed boot barrier was not proved. Stop and retain the installer diagnostic.",
            ),
            (
                "reboot_required_kernel_changed",
                "The installed kernel differs from the running kernel. Restart before continuing.",
            ),
        ]
    }
}

/// An AlmaLinux 9.x newer than the reviewed 9.8, for a precise refusal.
/// It never selects a plan: alma-carrier, the boot-image check and the client
/// SELinux module are reviewed for 9.8 only.
pub fn unreviewed_later_release(os_release: &str) -> Option<String> {
    let field = |key: &str| {
        let mut values = os_release
            .lines()
            .filter_map(|line| line.trim().strip_prefix(key)?.strip_prefix('='))
            .filter_map(literal);
        let first = values.next()?;
        values.next().is_none().then_some(first)
    };
    let version = field("VERSION_ID")?;
    let minor: u16 = version.strip_prefix("9.")?.parse().ok()?;
    (field("ID")? == "almalinux" && minor > 8).then(|| version.to_owned())
}

fn literal(raw: &str) -> Option<&str> {
    let value = if raw.starts_with('"') || raw.starts_with('\'') {
        let quote = raw.as_bytes()[0] as char;
        raw.strip_prefix(quote)?.strip_suffix(quote)?
    } else {
        raw
    };
    (!value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)))
    .then_some(value)
}

fn step(
    id: &'static str,
    title_en: &'static str,
    title_ru: &'static str,
    argv: &[&str],
    timeout_s: u64,
    needs_reboot_after: bool,
) -> Step {
    Step {
        id,
        title_en,
        title_ru,
        argv: argv.iter().map(|arg| (*arg).into()).collect(),
        timeout_s,
        needs_reboot_after,
    }
}

#[cfg(test)]
#[path = "almalinux98_tests.rs"]
mod tests;
