//! Издательский каталог. Он встраивается в бинарник после проверки подписи Debian.
use super::error::{need, refuse, Result};
use super::sources::PackagePin;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::OnceLock;

#[derive(Clone, Debug, Deserialize)]
#[serde(from = "FileRow")]
pub(crate) struct FilePin {
    pub package: String,
    pub path: String,
    pub mode: u32,
    pub kind: String,
    pub target: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(from = "ModuleRow")]
pub(crate) struct Module {
    pub path: String,
    pub name: String,
    pub depends: Vec<String>,
    pub aliases: Vec<String>,
    pub softdeps: Vec<String>,
    pub exports: Vec<String>,
    pub vermagic: String,
}

// Positional rows remove repeated JSON keys, preserving every pinned field.
type FileRow = super::editions::FileRow;
impl From<FileRow> for FilePin {
    fn from((package, path, mode, kind, target, sha256, size): FileRow) -> Self {
        Self {
            package,
            path,
            mode,
            kind,
            target,
            sha256,
            size,
        }
    }
}
type ModuleRow = super::editions::ModuleRow;
impl From<ModuleRow> for Module {
    fn from((path, name, depends, aliases, softdeps, exports, vermagic): ModuleRow) -> Self {
        Self {
            path,
            name,
            depends,
            aliases,
            softdeps,
            exports,
            vermagic,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    snapshot: String,
    inrelease_sha256: String,
    index_sha256: String,
    security_inrelease_sha256: String,
    security_index_sha256: String,
    packages: Vec<PackagePin>,
    builtins: BTreeMap<String, Vec<String>>,
}

pub(crate) struct Catalog {
    pub snapshot: String,
    pub release_sha256: String,
    pub security_release_sha256: String,
    pub editions_sha256: String,
    pub packages: BTreeMap<String, PackagePin>,
    pub files: BTreeMap<String, FilePin>,
    pub modules: BTreeMap<String, Module>,
    pub builtins: BTreeMap<String, Vec<String>>,
}

fn parse() -> Result<Catalog> {
    let header: Header = serde_json::from_str(include_str!("data/publisher/header.json"))
        .map_err(|_| refuse("publisher_catalog"))?;
    need(
        header.snapshot == super::SNAPSHOT
            && header.index_sha256.len() == 64
            && header.inrelease_sha256.len() == 64
            && header.security_inrelease_sha256.len() == 64
            && header.security_index_sha256.len() == 64,
        "publisher_catalog",
    )?;
    let mut files = BTreeMap::<String, FilePin>::new();
    for line in include_str!("data/publisher/files.jsonl").lines() {
        let pin: FilePin = serde_json::from_str(line).map_err(|_| refuse("publisher_catalog"))?;
        need(
            pin.path.starts_with('/')
                && pin.sha256.len() == 64
                && pin.size <= 128 << 20
                && matches!(pin.kind.as_str(), "file" | "link"),
            "publisher_catalog",
        )?;
        if let Some(before) = files.get(&pin.path) {
            need(
                before.sha256 == pin.sha256
                    && before.mode == pin.mode
                    && before.kind == pin.kind
                    && before.target == pin.target,
                "publisher_catalog",
            )?;
        } else {
            files.insert(pin.path.clone(), pin);
        }
    }
    need(
        super::libc_editions::validate(&files),
        "libc_edition_layout",
    )?;
    let mut modules = BTreeMap::new();
    for line in include_str!("data/publisher/modules.jsonl").lines() {
        let module: Module = serde_json::from_str(line).map_err(|_| refuse("publisher_catalog"))?;
        need(
            files.contains_key(&module.path) && !modules.contains_key(&module.path),
            "publisher_catalog",
        )?;
        modules.insert(module.path.clone(), module);
    }
    let mut packages = header
        .packages
        .into_iter()
        .map(|pin| (pin.name.clone(), pin))
        .collect();
    let mut builtins = header.builtins;
    let editions = super::editions::editions();
    super::editions::merge(
        editions,
        &mut packages,
        &mut files,
        &mut modules,
        &mut builtins,
    )?;
    Ok(Catalog {
        snapshot: header.snapshot,
        release_sha256: header.inrelease_sha256,
        security_release_sha256: header.security_inrelease_sha256,
        editions_sha256: editions.sha256.clone(),
        packages,
        files,
        modules,
        builtins,
    })
}

pub(crate) fn catalog() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        let catalog = parse().expect("проверенный издательский каталог Debian");
        // Unit builds use deliberately synthetic ELF. Installed/release binaries
        // and integration tests always bind the untouched published hashes.
        #[cfg(test)]
        let catalog = super::fixtures::catalog(catalog);
        catalog
    })
}

pub(crate) fn canonical(path: &str) -> Result<String> {
    need(path.starts_with('/') && !path.contains('\0'), "reader_path")?;
    let parts: Vec<_> = path[1..].split('/').collect();
    need(
        parts
            .iter()
            .all(|part| !part.is_empty() && *part != "." && *part != ".."),
        "reader_path",
    )?;
    if matches!(parts[0], "bin" | "sbin" | "lib" | "lib64") {
        Ok(format!("/usr{path}"))
    } else {
        Ok(path.to_owned())
    }
}

pub(crate) fn link_target(path: &str, target: &str) -> Result<String> {
    need(
        !target.is_empty() && target.len() <= 4096 && !target.contains('\0'),
        "archive_alias",
    )?;
    let joined = if target.starts_with('/') {
        target.to_owned()
    } else {
        format!(
            "{}/{}",
            path.rsplit_once('/')
                .ok_or_else(|| refuse("archive_alias"))?
                .0,
            target
        )
    };
    let mut parts = Vec::new();
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                need(parts.pop().is_some(), "archive_alias")?;
            }
            value => parts.push(value),
        }
    }
    canonical(&format!("/{}", parts.join("/")))
}
