//! Ubuntu 26.04's B-02 dracut sequence, using the coordinator's std-only API.
//!
//! The executor must persist its cursor and stop after *every* successful step
//! with `needs_reboot_after`, including the apply step in after_reboot_checks.
//! A different boot ID is required before resuming. Stop on nonzero exit/timeout;
//! never infer admission from matches(), a package version, or an empty plan.
use super::{Distro, PackageKind, Step};

pub struct Ubuntu2604;

impl Distro for Ubuntu2604 {
    fn id(&self) -> &'static str {
        "ubuntu2604"
    }

    fn matches(&self, os_release: &str) -> bool {
        matches_release(os_release)
    }

    fn package_kind(&self) -> PackageKind {
        PackageKind::Deb
    }

    fn client_package_file(&self, arch: &str) -> String {
        match arch {
            "x86_64" | "amd64" => "frivane-client_0.3.55-16411_amd64.deb".into(),
            // Package availability does not qualify an unreviewed boot profile.
            "aarch64" | "arm64" => "frivane-client_0.3.55-16411_arm64.deb".into(),
            _ => String::new(),
        }
    }

    fn prepare_steps(&self, _rel: &str) -> Vec<Step> {
        vec![
            step(
                "pause-updates",
                "Pause automatic updates",
                "Приостановить автоматические обновления",
                &[
                    "/usr/bin/systemctl",
                    "disable",
                    "--now",
                    "apt-daily.timer",
                    "apt-daily-upgrade.timer",
                ],
                120,
                false,
            ),
            step(
                "marker-absent",
                "Check cloud-init marker is absent",
                "Проверить отсутствие маркера cloud-init",
                &["/usr/bin/test", "!", "-e", "/etc/cloud/cloud-init.disabled"],
                10,
                false,
            ),
            step(
                "marker-not-symlink",
                "Check cloud-init marker is not a link",
                "Проверить, что маркер cloud-init не ссылка",
                &["/usr/bin/test", "!", "-L", "/etc/cloud/cloud-init.disabled"],
                10,
                false,
            ),
            // The Desktop image may have no cloud-init directory. Creating the
            // marker also keeps a later cloud-init install disabled. The installer
            // still decides whether the actual disabled profile is provable.
            step(
                "cloud-directory",
                "Prepare cloud-init marker directory",
                "Подготовить каталог маркера cloud-init",
                &[
                    "/usr/bin/install",
                    "-d",
                    "-o",
                    "root",
                    "-g",
                    "root",
                    "-m",
                    "0755",
                    "/etc/cloud",
                ],
                10,
                false,
            ),
            step(
                "disable-cloud-init",
                "Disable cloud-init; restart required",
                "Отключить cloud-init; нужна перезагрузка",
                &[
                    "/usr/bin/install",
                    "-o",
                    "root",
                    "-g",
                    "root",
                    "-m",
                    "0644",
                    "/dev/null",
                    "/etc/cloud/cloud-init.disabled",
                ],
                10,
                true,
            ),
        ]
    }

    fn after_reboot_checks(&self, rel: &str) -> Vec<Step> {
        vec![
            installer(
                rel,
                "prepare-cloud",
                "Prepare disabled cloud-init profile",
                "Подготовить отключённый профиль cloud-init",
                &["initrd-policy", "prepare-cloud", "--opt-in"],
                560,
                false,
            ),
            step(
                "rebuild-ordinary-initrd",
                "Rebuild ordinary dracut images",
                "Пересобрать обычные образы dracut",
                &["/usr/sbin/update-initramfs", "-u", "-k", "all"],
                900,
                false,
            ),
            installer(
                rel,
                "detect-root",
                "Inspect the local boot profile",
                "Проверить локальный профиль загрузки",
                &["initrd-policy", "detect"],
                120,
                false,
            ),
            installer(
                rel,
                "apply-dracut",
                "Apply networkless boot; restart required",
                "Включить защиту загрузки; нужна перезагрузка",
                &["initrd-policy", "apply", "--backend", "dracut", "--opt-in"],
                900,
                true,
            ),
            installer(
                rel,
                "verify-boot",
                "Verify the protected boot",
                "Проверить защищённую загрузку",
                &["initrd-policy", "verify", "--boot"],
                200,
                false,
            ),
        ]
    }

    fn install_client(&self, _rel: &str, pkg: &str) -> Vec<Step> {
        vec![step(
            "install-client-package",
            "Install the matching client package",
            "Установить пакет клиента той же версии",
            &["/usr/bin/dpkg", "--install", "--", pkg],
            300,
            false,
        )]
    }

    fn known_refusals(&self) -> &'static [(&'static str, &'static str)] {
        &[
            ("cloud_init_early_network_unverified", "Cloud-init is present without a reviewed disable marker. Stop and review the documented cloud preparation."),
            ("cloud_init_disabled_profile_unproved", "The disabled cloud-init files do not match a reviewed profile. Keep the refusal; do not edit units to pass."),
            ("cloud_init_switch_root_unverified", "The recurring networkless boot policy is not verified. Complete boot preparation and reboot before continuing."),
            ("debian_dracut_boot_profile_unreviewed", "The dracut boot image is not a reviewed networkless profile. Preserve the installer diagnostic."),
            ("owned_boot_package_unreviewed", "Installed boot packages differ from the reviewed versions. Preserve the refusal and package inventory."),
            ("owned_boot_profile_unproved", "The owned boot image does not prove the reviewed profile. Stop; do not modify the image to pass."),
            ("owned_boot_read_failed", "The owned boot image could not be read. Preserve the I/O diagnostic and stop."),
        ]
    }
}

fn step(
    id: &'static str,
    en: &'static str,
    ru: &'static str,
    argv: &[&str],
    timeout_s: u64,
    reboot: bool,
) -> Step {
    Step {
        id,
        title_en: en,
        title_ru: ru,
        argv: argv.iter().map(|s| (*s).into()).collect(),
        timeout_s,
        needs_reboot_after: reboot,
    }
}

fn installer(
    rel: &str,
    id: &'static str,
    en: &'static str,
    ru: &'static str,
    args: &[&str],
    timeout: u64,
    reboot: bool,
) -> Step {
    // rel/pkg are separately authenticated, root-owned inputs supplied by the
    // helper. No shell command string, PATH lookup, piping, or exit-code masking.
    let script = std::path::Path::new(rel).join("install.sh");
    let mut result = step(id, en, ru, &["/bin/bash"], timeout, reboot);
    result.argv.push(script.to_string_lossy().into_owned());
    result.argv.extend(args.iter().map(|s| (*s).into()));
    result
}

fn matches_release(input: &str) -> bool {
    if input.contains('\0') {
        return false;
    }
    let (mut id, mut version) = (None, None);
    for line in input.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw)) = line.split_once('=') else {
            continue;
        };
        let field = match key.trim() {
            "ID" => &mut id,
            "VERSION_ID" => &mut version,
            _ => continue,
        };
        if field.is_some() {
            return false;
        }
        let Some(value) = literal(raw.trim()) else {
            return false;
        };
        *field = Some(value);
    }
    id.as_deref() == Some("ubuntu") && version.as_deref() == Some("26.04")
}

// Only literal shell-style values; never source /etc/os-release or expand it.
// Concatenated quoting and unquoted shell metacharacters fail closed.
fn literal(raw: &str) -> Option<String> {
    if let Some(inner) = raw.strip_prefix('\'') {
        let inner = inner.strip_suffix('\'')?;
        return (!inner.contains('\'')).then(|| inner.to_owned());
    }
    if let Some(inner) = raw.strip_prefix('"') {
        let inner = inner.strip_suffix('"')?;
        let mut result = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => return None,
                '\\' => match chars.next()? {
                    escaped @ ('"' | '\\' | '$' | '`') => result.push(escaped),
                    other => {
                        result.push('\\');
                        result.push(other);
                    }
                },
                _ => result.push(c),
            }
        }
        return Some(result);
    }
    raw.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .then(|| raw.to_owned())
}

#[cfg(test)]
#[path = "ubuntu2604_tests.rs"]
mod tests;
