//! Проверка точного набора исходников. Данные закреплены при сборке, не из stdin.
use super::{Refusal, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackagePin {
    pub name: String,
    pub version: String,
    pub architecture: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourcePin {
    pub package: String,
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub mode: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub snapshot: String,
    pub inrelease_sha256: String,
    pub index_sha256: String,
    pub packages: Vec<PackagePin>,
    #[serde(skip)]
    pub files: Vec<SourcePin>,
}

/// Факты должен получать доверенный reader с O_NOFOLLOW и повторной fstat.
/// Этот модуль не открывает пути и не запускает shell из проверяемого дерева.
#[derive(Debug, Clone)]
pub struct SourceFact {
    pub path: String,
    pub package: String,
    pub regular: bool,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub links: u64,
    pub stable: bool,
    pub bytes: Vec<u8>,
}

pub fn catalog() -> Catalog {
    let mut value: Catalog = serde_json::from_str(include_str!("data/catalog.json"))
        .expect("встроенный каталог Debian должен быть корректным");
    for data in [
        include_str!("data/initramfs.json"),
        include_str!("data/cloud.json"),
    ] {
        let entries: Vec<SourcePin> = serde_json::from_str(data)
            .expect("встроенные исходники Debian должны быть корректными");
        value.files.extend(entries);
    }
    value
}

pub fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Сверяет артефакты пакетов, а не наличие cloud-init в установленной системе.
pub fn verify_packages(observed: &[PackagePin]) -> Result<()> {
    let expected = catalog().packages;
    let names: BTreeSet<_> = observed.iter().map(|p| &p.name).collect();
    if names.len() != observed.len() || observed.len() != expected.len() {
        return Err(Refusal::PackageSet);
    }
    for pin in &expected {
        if !observed
            .iter()
            .any(|actual| super::libc_editions::package_allowed(pin, actual))
        {
            return Err(Refusal::PackageIdentity);
        }
    }
    Ok(())
}

/// Проверяет весь выбранный пакетный каркас, включая дополнительные хуки.
/// Локальные хуки и конфигурация проверяются отдельным установленным затвором.
pub fn verify_sources(observed: &[SourceFact]) -> Result<()> {
    verify_pins(&catalog().files, observed)
}

/// Проверяет установленный каркас отдельно от облачного эталона.
/// После purge наличие cloud-init не требуется и не подставляется фикстурами.
pub fn verify_initramfs_sources(observed: &[SourceFact]) -> Result<()> {
    let pins: Vec<_> = catalog()
        .files
        .into_iter()
        .filter(|pin| pin.package == "initramfs-tools-core")
        .collect();
    verify_pins(&pins, observed)
}

fn verify_pins(pins: &[SourcePin], observed: &[SourceFact]) -> Result<()> {
    let paths: BTreeSet<_> = observed.iter().map(|f| &f.path).collect();
    if observed.len() != pins.len() || paths.len() != observed.len() {
        return Err(Refusal::SourceSet);
    }
    for pin in pins {
        let fact = observed
            .iter()
            .find(|f| f.path == pin.path)
            .ok_or(Refusal::SourceSet)?;
        verify_source(pin, fact)?;
    }
    Ok(())
}

pub(crate) fn verify_source(pin: &SourcePin, fact: &SourceFact) -> Result<()> {
    if fact.path != pin.path || fact.package != pin.package {
        return Err(Refusal::SourceIdentity);
    }
    if !fact.regular
        || fact.uid != 0
        || fact.gid != 0
        || fact.mode != pin.mode
        || fact.links != 1
        || !fact.stable
    {
        return Err(Refusal::SourceMetadata);
    }
    if fact.bytes.len() as u64 != pin.size || digest(&fact.bytes) != pin.sha256 {
        return Err(Refusal::SourceBytes);
    }
    Ok(())
}

pub(crate) fn pinned_bytes(path: &str, bytes: &[u8]) -> Result<()> {
    let pins = catalog();
    let pin = pins
        .files
        .iter()
        .find(|p| p.path == path)
        .ok_or(Refusal::SourceIdentity)?;
    if bytes.len() as u64 != pin.size || digest(bytes) != pin.sha256 {
        return Err(Refusal::SourceBytes);
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/source_tests.rs"]
mod tests;
