//! Signed Debian snapshot editions next to the reviewed 20261118 publisher catalog.
//! One edition is one gpgv-verified InRelease and Packages.xz of its own snapshot.
//! Every row binds to one exact (package, version); there are no ranges or wildcards.
//! A new cloud kernel only adds its own release-scoped paths. A revision of a
//! reviewed package must repeat the reviewed path layout; only content may differ.
use super::error::{need, refuse, Result};
use super::sources::{digest, PackagePin};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

/// Same positional layout as the publisher catalog: package, path, mode, kind,
/// target, sha256, size.
pub(super) type FileRow = (String, String, u32, String, String, String, u64);
pub(super) type ModuleRow = (
    String,
    String,
    Vec<String>,
    Vec<String>,
    Vec<String>,
    Vec<String>,
    String,
);
// The data rows carry the exact package version after the package name.
type Row = (String, String, String, u32, String, String, String, u64);

const SOURCES: [(&str, &str); 2] = [("debian", "trixie"), ("debian-security", "trixie-security")];
const INVALID: &str = "edition_catalog";

/// Signed origin of an edition; bound into `Editions::sha256` with the rows.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    snapshot: String,
    archive: String,
    suite: String,
    inrelease_sha256: String,
    index_sha256: String,
    packages: Vec<PackagePin>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    editions: Vec<Snapshot>,
    builtins: BTreeMap<String, Vec<String>>,
}

#[derive(Debug)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) struct Kernel {
    pub release: String,
    pub pin: PackagePin,
    pub files: Vec<FileRow>,
    pub modules: Vec<ModuleRow>,
    pub builtin: (String, Vec<String>),
}

#[derive(Debug)]
pub(super) struct Revision {
    pub pin: PackagePin,
    pub files: Vec<FileRow>,
}

#[derive(Debug)]
// kernels and sha256 are read only by the Linux-only publisher module.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) struct Editions {
    pub kernels: Vec<Kernel>,
    pub revisions: Vec<Revision>,
    /// Binds all three data files into the archive identity.
    pub sha256: String,
}

fn hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn stamp(value: &str) -> bool {
    value.len() == 16
        && value.bytes().enumerate().all(|(index, b)| match index {
            8 => b == b'T',
            15 => b == b'Z',
            _ => b.is_ascii_digit(),
        })
        && value > super::SNAPSHOT
}

/// Only the reviewed Debian 13 cloud flavour of the 6.12 series is a kernel edition.
pub(super) fn kernel_release(name: &str) -> Option<&str> {
    let release = name.strip_prefix("linux-image-")?;
    let (version, flavour) = release.split_once('+')?;
    let mut parts = version.split('.');
    let exact = parts.next() == Some("6")
        && parts.next() == Some("12")
        && parts.next().is_some_and(|p| {
            !p.is_empty() && p.len() <= 4 && p.bytes().all(|b| b.is_ascii_digit())
        })
        && parts.next().is_none()
        && flavour == "deb13-cloud-amd64";
    exact.then_some(release)
}

fn kernel_path(release: &str, path: &str) -> bool {
    path.starts_with(&format!("/usr/lib/modules/{release}/"))
        || ["System.map", "config", "vmlinuz"]
            .iter()
            .any(|name| path == format!("/boot/{name}-{release}"))
}

fn canonical(path: &str) -> bool {
    path.len() <= 4096
        && path.strip_prefix('/').is_some_and(|tail| {
            let parts: Vec<_> = tail.split('/').collect();
            !matches!(parts[0], "bin" | "sbin" | "lib" | "lib64")
                && parts.iter().all(|part| {
                    !part.is_empty() && *part != "." && *part != ".." && !part.contains('\0')
                })
        })
}

fn row_valid(kind: &str, target: &str, sha256: &str, size: u64) -> bool {
    hex64(sha256)
        && size <= 128 << 20
        && match kind {
            "file" => target.is_empty(),
            "link" => {
                !target.is_empty()
                    && sha256 == digest(target.as_bytes())
                    && size == target.len() as u64
            }
            _ => false,
        }
}

pub(super) fn parse(raw: &str, files: &str, modules: &str) -> Result<Editions> {
    let sha256 = digest(format!("{raw}\0{files}\0{modules}").as_bytes());
    let header: Header = serde_json::from_str(raw).map_err(|_| refuse(INVALID))?;
    let mut snapshots = BTreeSet::new();
    let mut owners = BTreeMap::<(String, String), PackagePin>::new();
    let mut kernel_names = BTreeSet::new();
    for edition in &header.editions {
        need(
            stamp(&edition.snapshot)
                && SOURCES.contains(&(edition.archive.as_str(), edition.suite.as_str()))
                && hex64(&edition.inrelease_sha256)
                && hex64(&edition.index_sha256)
                && !edition.packages.is_empty()
                && snapshots.insert((edition.snapshot.clone(), edition.archive.clone())),
            INVALID,
        )?;
        for pin in &edition.packages {
            let key = (pin.name.clone(), pin.version.clone());
            need(
                hex64(&pin.sha256)
                    && matches!(pin.architecture.as_str(), "amd64" | "all")
                    && !pin.version.is_empty()
                    && owners.insert(key, pin.clone()).is_none()
                    && (kernel_release(&pin.name).is_none()
                        || kernel_names.insert(pin.name.clone())),
                INVALID,
            )?;
        }
    }
    let mut rows = BTreeMap::<(String, String), BTreeMap<String, FileRow>>::new();
    for line in files.lines() {
        let (package, version, path, mode, kind, target, sha256, size): Row =
            serde_json::from_str(line).map_err(|_| refuse(INVALID))?;
        let key = (package.clone(), version);
        need(
            owners.contains_key(&key)
                && canonical(&path)
                && mode <= 0o7777
                && row_valid(&kind, &target, &sha256, size)
                && kernel_release(&package).is_none_or(|release| kernel_path(release, &path)),
            INVALID,
        )?;
        let set = rows.entry(key).or_default();
        let row = (package, path.clone(), mode, kind, target, sha256, size);
        need(set.insert(path, row).is_none(), INVALID)?;
    }
    need(rows.len() == owners.len(), INVALID)?;
    let mut by_release = BTreeMap::<String, Vec<ModuleRow>>::new();
    let mut module_paths = BTreeSet::new();
    for line in modules.lines() {
        let module: ModuleRow = serde_json::from_str(line).map_err(|_| refuse(INVALID))?;
        let release = module
            .0
            .strip_prefix("/usr/lib/modules/")
            .and_then(|tail| tail.split_once('/'))
            .map(|pair| pair.0.to_owned())
            .ok_or_else(|| refuse(INVALID))?;
        let owner = owners
            .keys()
            .find(|(name, _)| kernel_release(name) == Some(release.as_str()))
            .ok_or_else(|| refuse(INVALID))?;
        need(
            rows[owner]
                .get(&module.0)
                .is_some_and(|row| row.3 == "file")
                && module.0.contains(".ko")
                && !module.1.is_empty()
                && module.6.split_ascii_whitespace().next() == Some(release.as_str())
                && module_paths.insert(module.0.clone()),
            INVALID,
        )?;
        by_release.entry(release).or_default().push(module);
    }
    let mut builtins = header.builtins;
    let mut kernels = Vec::new();
    let mut revisions = Vec::new();
    for (key, pin) in owners {
        let files: Vec<FileRow> = rows
            .remove(&key)
            .unwrap_or_default()
            .into_values()
            .collect();
        let Some(release) = kernel_release(&pin.name).map(str::to_owned) else {
            revisions.push(Revision { pin, files });
            continue;
        };
        let path = format!("/usr/lib/modules/{release}/modules.builtin");
        let lines = builtins.remove(&path).ok_or_else(|| refuse(INVALID))?;
        let text = format!("{}\n", lines.join("\n"));
        need(
            files
                .iter()
                .any(|row| row.1 == path && row.3 == "file" && row.5 == digest(text.as_bytes()))
                && files
                    .iter()
                    .any(|row| row.1 == format!("/boot/vmlinuz-{release}")),
            INVALID,
        )?;
        let modules = by_release.remove(&release).ok_or_else(|| refuse(INVALID))?;
        kernels.push(Kernel {
            release,
            pin,
            files,
            modules,
            builtin: (path, lines),
        });
    }
    need(builtins.is_empty() && by_release.is_empty(), INVALID)?;
    Ok(Editions {
        kernels,
        revisions,
        sha256,
    })
}

const HEADER: &str = include_str!("data/editions/header.json");
const FILES: &str = include_str!("data/editions/files.jsonl");
const MODULES: &str = include_str!("data/editions/modules.jsonl");

pub(super) fn editions() -> &'static Editions {
    static EDITIONS: OnceLock<Editions> = OnceLock::new();
    EDITIONS
        .get_or_init(|| parse(HEADER, FILES, MODULES).expect("reviewed Debian snapshot editions"))
}

/// Adds kernel editions to the catalog after the base and every revision were
/// checked. A revision must name a reviewed package of the same architecture;
/// its layout is checked by `libc_editions::validate` against the base rows.
#[cfg(target_os = "linux")]
pub(super) fn merge(
    data: &Editions,
    packages: &mut BTreeMap<String, PackagePin>,
    files: &mut BTreeMap<String, super::publisher::FilePin>,
    modules: &mut BTreeMap<String, super::publisher::Module>,
    builtins: &mut BTreeMap<String, Vec<String>>,
) -> Result<()> {
    use super::publisher::{FilePin, Module};
    for revision in &data.revisions {
        let base = packages
            .get(&revision.pin.name)
            .ok_or_else(|| refuse("edition_package_unreviewed"))?;
        let reviewed = files
            .values()
            .filter(|pin| pin.package == base.name)
            .count();
        need(
            base.architecture == revision.pin.architecture
                && base.version != revision.pin.version
                && reviewed == revision.files.len(),
            "edition_layout",
        )?;
    }
    for kernel in &data.kernels {
        need(
            kernel.pin.architecture == "amd64"
                && kernel.pin.name == format!("linux-image-{}", kernel.release)
                && !packages.contains_key(&kernel.pin.name)
                && !builtins.contains_key(&kernel.builtin.0)
                && kernel.files.iter().all(|row| !files.contains_key(&row.1)),
            "edition_kernel",
        )?;
        packages.insert(kernel.pin.name.clone(), kernel.pin.clone());
        for row in &kernel.files {
            files.insert(row.1.clone(), FilePin::from(row.clone()));
        }
        for row in &kernel.modules {
            modules.insert(row.0.clone(), Module::from(row.clone()));
        }
        builtins.insert(kernel.builtin.0.clone(), kernel.builtin.1.clone());
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/edition_tests.rs"]
mod tests;
