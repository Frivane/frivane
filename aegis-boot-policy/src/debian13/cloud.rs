//! Путь первого допуска: доказанное отсутствие cloud-init после перезагрузки.
//! Маркер не подавляет ds-identify/hotplug и положительного результата не даёт.
use super::{Refusal, Result};
use std::collections::BTreeSet;

pub const SCAN_ROOTS: [&str; 22] = [
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    "/etc/systemd/system",
    "/run/systemd/system",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/run/systemd/generator.late",
    "/run/systemd/system-generators",
    "/etc/systemd/system-generators",
    "/usr/local/lib/systemd/system-generators",
    "/usr/lib/systemd/system-generators",
    "/lib/systemd/system-generators",
    "/etc/udev/rules.d",
    "/run/udev/rules.d",
    "/usr/local/lib/udev/rules.d",
    "/usr/lib/udev/rules.d",
    "/lib/udev/rules.d",
    "/usr/lib/cloud-init",
];

pub const ABSENT_PATHS: [&str; 8] = [
    "/usr/bin/cloud-init",
    "/usr/lib/cloud-init/ds-identify",
    "/usr/lib/cloud-init/hook-hotplug",
    "/usr/lib/systemd/system-generators/cloud-init-generator",
    "/etc/cloud/cloud-init.disabled",
    "/var/lib/aegis-install/cloud-bootstrap-detachment.json",
    "/etc/systemd/system/cloud-final.service.wants/snapd.seeded.service",
    "/run/cloud-init",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageState {
    Purged,
    ConfigFiles,
    Installed,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct AbsenceFacts {
    pub package: PackageState,
    pub prepared_boot: String,
    pub current_boot: String,
    pub pid1_boot: String,
    /// Полные снимки каталогов; ошибка чтения не равна пустому каталогу.
    pub scanned_roots: Vec<String>,
    pub absent_paths: Vec<String>,
    /// Найденные юниты, генераторы, hotplug, drop-in, зависимости и процессы.
    pub residual_entries: Vec<String>,
    pub scan_complete: bool,
    pub pid1_inventory_complete: bool,
    pub changed_during_read: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct AbsentForBoot {
    boot_id: String,
}

impl AbsentForBoot {
    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }
}

fn exact_set(observed: &[String], expected: &[&str]) -> bool {
    let actual: BTreeSet<_> = observed.iter().map(String::as_str).collect();
    actual.len() == observed.len() && actual == expected.iter().copied().collect()
}

fn boot_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
        && value
            .bytes()
            .any(|b| (b'1'..=b'9').contains(&b) || (b'a'..=b'f').contains(&b))
}

pub fn qualify_absence(facts: &AbsenceFacts) -> Result<AbsentForBoot> {
    if facts.package != PackageState::Purged {
        return Err(Refusal::CloudPackagePresent);
    }
    if !facts.scan_complete
        || !facts.pid1_inventory_complete
        || facts.changed_during_read
        || !exact_set(&facts.scanned_roots, &SCAN_ROOTS)
        || !exact_set(&facts.absent_paths, &ABSENT_PATHS)
    {
        return Err(Refusal::CloudInventory);
    }
    if !facts.residual_entries.is_empty() {
        return Err(Refusal::CloudResidue);
    }
    if !boot_id(&facts.prepared_boot)
        || !boot_id(&facts.current_boot)
        || facts.prepared_boot == facts.current_boot
        || facts.pid1_boot != facts.current_boot
    {
        return Err(Refusal::BootIdentity);
    }
    Ok(AbsentForBoot {
        boot_id: facts.current_boot.clone(),
    })
}
