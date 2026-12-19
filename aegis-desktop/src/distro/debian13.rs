//! Debian 13 uses the native local-root classic policy, not Ubuntu preparation.
use super::{Distro, PackageKind, Step};
use std::{collections::BTreeMap, path::Path};

pub struct Debian13;

const REFUSALS: &[(&str, &str)] = &[
    ("invalid_release_root", "Use an absolute verified administrative release directory."),
    ("cloud_init_present", "Remove cloud-init and what apt purge leaves behind, then restart: sudo apt purge cloud-init && sudo rm -rf /etc/cloud /var/lib/cloud && sudo reboot. Then run aegis-desktop --no-gui resume."),
    ("policy_cloud_preparation_forbidden", "Debian 13 requires cloud-init removal and a reboot; prepare-cloud is unsupported."),
    ("policy_classic_preparation_unsupported", "Use apply with the classic backend on Debian 13; prepare-classic is unsupported."),
    ("policy_reboot_after_purge_required", "Reboot after the last package operation before applying the boot policy."),
    ("framework_modules_unreviewed", "This initramfs configuration is outside the reviewed Debian profile. Keep protection and collect facts."),
    ("framework_inventory_unreviewed", "An initramfs hook or package is outside the reviewed Debian profile. Keep protection and collect facts."),
    ("package_unreviewed", "Installed boot packages (for example libc6 after a Debian security update) are newer than the versions reviewed for this Frivane release. Full-device protection stays off. Do not downgrade packages; a Frivane update that includes the newer versions is needed."),
    ("kernel_unreviewed", "The running kernel is not among the kernels reviewed for this Frivane release. Full-device protection stays off. Do not downgrade; a Frivane update that includes this kernel is needed."),
    ("distribution_unreviewed", "This distribution is outside the reviewed Debian profile."),
    ("local_root_unproved", "The Debian policy could not prove the supported local boot and root layout."),
    ("unsupported_platform", "The reviewed Debian 13 boot profile requires Linux x86_64."),
    ("policy_reboot_required", "Reboot normally, then run boot verification before continuing."),
    ("policy_boot_identity", "The running boot does not match the verified Debian policy image."),
    ("policy_explicit_inverse_required", "Roll back or uninstall the boot policy before updating the kernel or rebuilding initramfs."),
];

impl Distro for Debian13 {
    fn id(&self) -> &'static str {
        "debian13"
    }

    fn matches(&self, os_release: &str) -> bool {
        matches_identity(os_release, "debian", "13")
    }

    fn package_kind(&self) -> PackageKind {
        PackageKind::Deb
    }

    fn client_package_file(&self, arch: &str) -> String {
        match arch {
            "x86_64" | "amd64" => "frivane-client_0.3.55-16411_amd64.deb".into(),
            // Package availability does not bypass the installer boot-profile gate.
            "aarch64" | "arm64" => "frivane-client_0.3.55-16411_arm64.deb".into(),
            _ => String::new(),
        }
    }

    fn prepare_steps(&self, rel: &str) -> Vec<Step> {
        if !valid_root(rel) {
            return vec![invalid_root()];
        }
        vec![
            // Native apply requires dpkg/status to predate this boot. The
            // desktop/client installation just changed it: acknowledge a real
            // reboot before detect/apply rather than weakening that admission.
            Step {
                id: "package-reboot",
                title_en: "Restart after package installation before protecting boot",
                title_ru: "Перезагрузить после установки пакетов перед защитой загрузки",
                argv: vec!["/usr/bin/true".into()],
                timeout_s: 10,
                needs_reboot_after: true,
            },
            policy_step(
                rel,
                "detect",
                "Check Debian boot profile",
                "Проверка профиля загрузки Debian",
                &["detect"],
                false,
            ),
            policy_step(
                rel,
                "apply",
                "Protect boot and reboot",
                "Защита загрузки и перезагрузка",
                &["apply", "--backend", "classic", "--opt-in"],
                true,
            ),
        ]
    }

    fn after_reboot_checks(&self, rel: &str) -> Vec<Step> {
        if !valid_root(rel) {
            return vec![invalid_root()];
        }
        vec![policy_step(
            rel,
            "verify-boot",
            "Verify the protected boot",
            "Проверка защищённой загрузки",
            &["verify", "--boot"],
            false,
        )]
    }

    fn install_client(&self, rel: &str, pkg: &str) -> Vec<Step> {
        if !valid_root(rel) {
            return vec![invalid_root()];
        }
        // `pkg` is the verified absolute package path selected by the core.
        // Do not interpolate it into a shell or perform dependency downloads.
        vec![Step {
            id: "install-client",
            title_en: "Install the client package",
            title_ru: "Установка пакета клиента",
            argv: vec![
                "/usr/bin/dpkg".into(),
                "--install".into(),
                "--".into(),
                pkg.into(),
            ],
            timeout_s: 300,
            needs_reboot_after: false,
        }]
    }

    fn known_refusals(&self) -> &'static [(&'static str, &'static str)] {
        REFUSALS
    }
}

fn valid_root(rel: &str) -> bool {
    Path::new(rel).is_absolute()
        && !rel.chars().any(|c| matches!(c, '\0' | '\r' | '\n'))
        && !rel.split('/').any(|part| matches!(part, "." | ".."))
}

fn invalid_root() -> Step {
    Step {
        id: "invalid_release_root",
        title_en: "Invalid administrative release directory",
        title_ru: "Недопустимый каталог административного выпуска",
        argv: vec!["/usr/bin/false".into()],
        timeout_s: 5,
        needs_reboot_after: false,
    }
}

fn policy_step(
    rel: &str,
    id: &'static str,
    title_en: &'static str,
    title_ru: &'static str,
    arguments: &[&str],
    needs_reboot_after: bool,
) -> Step {
    let mut argv = vec![
        "/bin/bash".into(),
        Path::new(rel)
            .join("install.sh")
            .to_string_lossy()
            .into_owned(),
        "initrd-policy".into(),
    ];
    argv.extend(arguments.iter().map(|argument| (*argument).into()));
    Step {
        id,
        title_en,
        title_ru,
        argv,
        timeout_s: 1000,
        needs_reboot_after,
    }
}

// Parse data, never source os-release in a shell. Reject duplicate assignments
// and malformed quoting rather than selecting a distro from ambiguous input.
pub(super) fn matches_identity(text: &str, id: &str, version: &str) -> bool {
    parse_release(text).is_some_and(|v| {
        v.get("ID").map(String::as_str) == Some(id)
            && v.get("VERSION_ID").map(String::as_str) == Some(version)
    })
}

fn parse_release(text: &str) -> Option<BTreeMap<&str, String>> {
    let mut values = BTreeMap::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, raw) = line.split_once('=')?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
            || key.as_bytes()[0].is_ascii_digit()
        {
            return None;
        }
        let value = release_value(raw)?;
        if values.insert(key, value).is_some() {
            return None;
        }
    }
    Some(values)
}

fn release_value(raw: &str) -> Option<String> {
    let quote = raw.chars().next();
    if quote == Some('\'') {
        let inner = raw.strip_prefix('\'')?.strip_suffix('\'')?;
        return (!inner.contains(['\'', '\0'])).then(|| inner.to_owned());
    }
    if quote == Some('"') {
        let inner = raw.strip_prefix('"')?.strip_suffix('"')?;
        let mut chars = inner.chars();
        let mut value = String::new();
        while let Some(c) = chars.next() {
            if c == '\\' {
                let escaped = chars.next()?;
                if !matches!(escaped, '"' | '\\' | '$' | '`') {
                    return None;
                }
                value.push(escaped);
            } else if matches!(c, '"' | '$' | '`' | '\0') {
                return None;
            } else {
                value.push(c);
            }
        }
        return Some(value);
    }
    raw.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .then(|| raw.to_owned())
}

#[cfg(test)]
#[path = "debian13_tests.rs"]
mod tests;
