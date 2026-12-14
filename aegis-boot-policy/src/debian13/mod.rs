//! Профиль исходников Debian. Это не разрешение загрузки или снятия защиты.
//! Доверенное чтение inode и транзакции остаются в общем механизме политики.

#[cfg(target_os = "linux")]
pub(crate) mod archive;
pub mod boot;
pub mod cloud;
#[cfg(target_os = "linux")]
mod cmdline;
pub mod command;
mod editions;
pub mod error;
#[cfg(target_os = "linux")]
mod gate;
#[cfg(target_os = "linux")]
mod host;
mod libc_editions;
#[cfg(target_os = "linux")]
mod modules;
#[cfg(target_os = "linux")]
pub(crate) mod policy;
#[cfg(target_os = "linux")]
pub(crate) mod process;
#[cfg(target_os = "linux")]
mod publisher;
#[cfg(target_os = "linux")]
pub(crate) mod reader;
pub mod sources;
#[cfg(target_os = "linux")]
mod tool;

use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "debian13-amd64-initramfs-tools-local-v1";
pub const SNAPSHOT: &str = "20261118T000000Z";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    Distribution,
    Architecture,
    PackageSet,
    PackageIdentity,
    SourceSet,
    SourceIdentity,
    SourceMetadata,
    SourceBytes,
    BootControlFlow,
    CloudPackagePresent,
    CloudInventory,
    CloudResidue,
    BootIdentity,
    InstalledFactsMissing,
}

pub type Result<T> = std::result::Result<T, Refusal>;

/// Явный выбор без fallback по архитектуре. Ubuntu сюда не направляется.
pub fn select(id: &str, version_id: &str, architecture: &str) -> Result<&'static str> {
    if id != "debian" || version_id != "13" {
        return Err(Refusal::Distribution);
    }
    if architecture != "amd64" {
        return Err(Refusal::Architecture);
    }
    Ok(PROFILE)
}

/// Условия, которые пакетные фикстуры без root доказать не могут.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingFact {
    InstalledSourcesAndConfiguration,
    AliasAndElfClosure,
    LocalKernelAndModuleClosure,
    ArchiveRolesAndParentBarrier,
    CloudAbsenceAfterReboot,
    TransactionAndInverseAcceptance,
}

pub const MISSING_FACTS: [MissingFact; 6] = [
    MissingFact::InstalledSourcesAndConfiguration,
    MissingFact::AliasAndElfClosure,
    MissingFact::LocalKernelAndModuleClosure,
    MissingFact::ArchiveRolesAndParentBarrier,
    MissingFact::CloudAbsenceAfterReboot,
    MissingFact::TransactionAndInverseAcceptance,
];

/// Профиль этапа 1 никогда не превращает проверку исходников в допуск хоста.
pub fn installed_admission() -> Result<()> {
    Err(Refusal::InstalledFactsMissing)
}

#[cfg(all(test, target_os = "linux"))]
#[path = "tests/fixture.rs"]
mod fixtures;
