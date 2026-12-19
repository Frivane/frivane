mod files;
mod json;
mod ownership;

use super::cli::Options;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub(super) fn verify(options: &Options) -> Result<(), String> {
    let directory = &options.directory;
    if !directory.is_dir() || directory.is_symlink() {
        return Err("package directory is missing or a symlink".into());
    }
    let release = options
        .release_manifest
        .as_deref()
        .map(files::read_json)
        .transpose()?;
    let marker_name = marker_name(release.as_ref())?;
    let marker = files::read_json(&directory.join(marker_name))?;
    let version = marker
        .get("version")
        .and_then(Value::as_str)
        .ok_or("split manifest has no version")?;
    if options.version.as_deref().is_some_and(|v| v != version) {
        return Err("split manifest version mismatch".into());
    }
    if !valid_version(version) {
        return Err("invalid split manifest version".into());
    }
    if marker["deb_arch"].as_str() != Some(&options.arch) {
        return Err("split manifest architecture mismatch".into());
    }
    let packages = marker["packages"]
        .as_object()
        .filter(|p| {
            p.len() == 2 && p.contains_key("frivane-server") && p.contains_key("frivane-client")
        })
        .ok_or("split manifest package pair mismatch")?;
    if options.server_deb.is_some() != options.client_deb.is_some() {
        return Err("both selected DEB paths are required together".into());
    }
    let split = release
        .as_ref()
        .map(|release| release_split(options, release, version))
        .transpose()?;
    if release.is_none() && options.source_sha.is_some() {
        return Err("--source-sha requires --release-manifest".into());
    }
    let mut expected = BTreeSet::new();
    for (role, selected) in [
        ("server", &options.server_deb),
        ("client", &options.client_deb),
    ] {
        let package = format!("frivane-{role}");
        let name = format!("{package}_{version}_{}.deb", options.arch);
        if packages[&package]["deb_file"].as_str() != Some(&name) {
            return Err(format!("split manifest {package} filename mismatch"));
        }
        let path = directory.join(&name);
        if selected.as_ref().is_some_and(|p| p != &path) {
            return Err(format!("selected {role} DEB differs from manifest path"));
        }
        verify_package(directory, &path, &name, role, split)?;
        expected.insert(name);
    }
    files::inventory(directory, &options.arch, "deb", &expected)?;
    let sidecars = expected
        .iter()
        .map(|name| format!("{name}.sha256"))
        .collect();
    files::inventory(directory, &options.arch, "deb.sha256", &sidecars)
}

fn marker_name(release: Option<&Value>) -> Result<&str, String> {
    let deb = release.map(|r| &r["artifacts"]["deb"]);
    let marker_name = if let Some(deb) = deb {
        deb["manifest_path"].as_str().unwrap_or("")
    } else {
        "split-deb-packages.manifest.json"
    };
    if ![
        "split-deb-packages.manifest.json",
        "split-deb-packages-aarch64.manifest.json",
        "split-deb-packages-x86_64.manifest.json",
    ]
    .contains(&marker_name)
    {
        return Err("invalid split DEB marker path".into());
    }
    Ok(marker_name)
}

fn valid_version(version: &str) -> bool {
    (1..=81).contains(&version.len())
        && version.as_bytes()[0].is_ascii_digit()
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+:~-".contains(&b))
}

fn release_split<'a>(
    options: &Options,
    release: &'a Value,
    version: &str,
) -> Result<&'a Value, String> {
    let deb = &release["artifacts"]["deb"];
    let upstream = release["version"].as_str();
    if release["schema"] != "aegis_linux_release_manifest_v1"
        || !upstream
            .is_some_and(|upstream| version == upstream || valid_revision(upstream, version))
        || deb
            .get("split_version")
            .unwrap_or(&release["version"])
            .as_str()
            != Some(version)
    {
        return Err("release manifest identity mismatch".into());
    }
    let arch = match options.arch.as_str() {
        "amd64" => "x86_64",
        "arm64" => "aarch64",
        "armhf" => "armv7l",
        _ => unreachable!(),
    };
    if release["arch"] != arch {
        return Err("release manifest architecture mismatch".into());
    }
    if options
        .source_sha
        .as_deref()
        .is_some_and(|sha| release["git_sha"].as_str() != Some(sha))
    {
        return Err("release manifest source SHA mismatch".into());
    }
    if deb["status"] != "ready" {
        return Err("release manifest does not bind split DEB marker".into());
    }
    let split = &deb["split"];
    if !split.is_object() {
        return Err("release manifest missing split DEB hashes".into());
    }
    Ok(split)
}

fn valid_revision(upstream: &str, version: &str) -> bool {
    version
        .strip_prefix(upstream)
        .and_then(|v| v.strip_prefix('-'))
        .is_some_and(|v| {
            (1..=18).contains(&v.len())
                && matches!(v.as_bytes()[0], b'1'..=b'9')
                && v.bytes().all(|b| b.is_ascii_digit())
        })
}

fn verify_package(
    directory: &Path,
    path: &Path,
    name: &str,
    role: &str,
    split: Option<&Value>,
) -> Result<(), String> {
    let sidecar = directory.join(format!("{name}.sha256"));
    files::regular(path)?;
    files::regular(&sidecar)?;
    if files::size(path)? > 512 * 1024 * 1024 || files::size(&sidecar)? > 128 {
        return Err(format!("oversized package or sidecar: {name}"));
    }
    let mut hasher = Sha256::new();
    let mut file = File::open(path).map_err(|e| files::io_error(e, path))?;
    let mut buffer = vec![0; 1024 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|e| files::io_error(e, path))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let digest = hex::encode(hasher.finalize());
    if files::read_text(&sidecar, true)? != format!("{digest}  {name}\n") {
        return Err(format!("original SHA sidecar mismatch: {name}"));
    }
    if let Some(split) = split {
        let entry = &split[role];
        if !entry.is_object()
            || entry["path"] != name
            || entry["sha256_path"] != format!("{name}.sha256")
            || entry["sha256"] != digest
        {
            return Err(format!("release manifest SHA mismatch: {name}"));
        }
    }
    ownership::verify(path, name)
}
