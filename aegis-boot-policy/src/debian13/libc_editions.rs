//! Finite signed Debian package revisions; architecture and entire file metadata
//! bind to one package version. The first entries are the libc editions; signed
//! snapshot editions add revisions of other reviewed packages through the same
//! exact checks. This catalog never selects a new boot architecture.
use super::sources::PackagePin;
use serde::Deserialize;
#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
use std::sync::OnceLock;

type FileRow = super::editions::FileRow;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Edition {
    name: String,
    version: String,
    architecture: String,
    sha256: String,
    files: Vec<FileRow>,
}

fn editions() -> &'static Vec<Edition> {
    static EDITIONS: OnceLock<Vec<Edition>> = OnceLock::new();
    EDITIONS.get_or_init(|| {
        let mut all: Vec<Edition> = serde_json::from_str(include_str!("data/libc_editions.json"))
            .expect("reviewed Debian libc editions");
        all.extend(
            super::editions::editions()
                .revisions
                .iter()
                .map(|revision| Edition {
                    name: revision.pin.name.clone(),
                    version: revision.pin.version.clone(),
                    architecture: revision.pin.architecture.clone(),
                    sha256: revision.pin.sha256.clone(),
                    files: revision.files.clone(),
                }),
        );
        all
    })
}

/// A reviewed package with at least one signed revision next to its pin.
#[cfg(target_os = "linux")]
pub(super) fn revised(name: &str) -> bool {
    editions().iter().any(|edition| edition.name == name)
}

pub(super) fn package_allowed(original: &PackagePin, actual: &PackagePin) -> bool {
    original == actual
        || (original.name == actual.name
            && original.architecture == actual.architecture
            && editions().iter().any(|edition| {
                !edition.files.is_empty()
                    && edition.name == actual.name
                    && edition.version == actual.version
                    && edition.architecture == actual.architecture
                    && edition.sha256 == actual.sha256
            }))
}

#[cfg(target_os = "linux")]
pub(super) fn version_allowed(original: &PackagePin, version: &str, architecture: &str) -> bool {
    original.architecture == architecture
        && (original.version == version
            || editions().iter().any(|edition| {
                edition.name == original.name
                    && edition.version == version
                    && edition.architecture == architecture
            }))
}

#[cfg(target_os = "linux")]
pub(super) fn file(
    original: &super::publisher::FilePin,
    version: &str,
    architecture: &str,
) -> super::error::Result<super::publisher::FilePin> {
    use super::error::{need, refuse};
    if !revised(&original.package) {
        return Ok(original.clone());
    }
    let baseline = &super::publisher::catalog().packages[&original.package];
    if version == baseline.version && architecture == baseline.architecture {
        return Ok(original.clone());
    }
    // Even though arm64 source hashes are retained, the current publisher and
    // role/ELF/kernel graph are amd64. No architecture fallback is permitted.
    need(architecture == baseline.architecture, "package_unreviewed")?;
    let edition = editions()
        .iter()
        .find(|edition| {
            edition.name == original.package
                && edition.version == version
                && edition.architecture == architecture
        })
        .ok_or_else(|| refuse("package_unreviewed"))?;
    let row = edition
        .files
        .iter()
        .find(|row| row.1 == original.path)
        .ok_or_else(|| refuse("package_unreviewed"))?;
    need(
        row.0 == original.package
            && row.2 == original.mode
            && row.3 == original.kind
            && row.4 == original.target,
        "libc_edition_layout",
    )?;
    let mut pin = original.clone();
    pin.sha256 = row.5.clone();
    pin.size = row.6;
    Ok(pin)
}

/// Check the complete reviewed path/layout set before any new edition is used.
/// Each (package, version, architecture) is unique, and every amd64/all revision
/// repeats each reviewed path of its package with the same mode, kind and target.
#[cfg(target_os = "linux")]
pub(super) fn validate(files: &BTreeMap<String, super::publisher::FilePin>) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    editions()
        .iter()
        .all(|edition| seen.insert((&edition.name, &edition.version, &edition.architecture)))
        && editions()
            .iter()
            .filter(|edition| edition.architecture != "arm64")
            .all(|edition| layout(files, edition))
}

#[cfg(target_os = "linux")]
fn layout(files: &BTreeMap<String, super::publisher::FilePin>, edition: &Edition) -> bool {
    let baseline: BTreeMap<_, _> = files
        .values()
        .filter(|pin| pin.package == edition.name)
        .map(|pin| (pin.path.as_str(), pin))
        .collect();
    let selected: BTreeMap<_, _> = edition
        .files
        .iter()
        .filter(|row| baseline.contains_key(row.1.as_str()))
        .map(|row| (row.1.as_str(), row))
        .collect();
    !baseline.is_empty()
        && selected.len() == baseline.len()
        && baseline.iter().all(|(path, original)| {
            selected.get(path).is_some_and(|row| {
                row.0 == original.package
                    && row.2 == original.mode
                    && row.3 == original.kind
                    && row.4 == original.target
            })
        })
}

#[cfg(test)]
#[path = "tests/libc_edition_tests.rs"]
mod tests;
