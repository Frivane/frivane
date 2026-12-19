//! Prepare unsigned desktop delivery metadata. Signing remains owner-held.
use aegis_desktop::{
    distro::{Distro, PackageKind},
    Result,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::Path};

pub fn run(args: &[String]) -> Result<()> {
    let mut options = BTreeMap::new();
    if !args.len().is_multiple_of(2) {
        return Err("manifest options require pairs".into());
    }
    for pair in args.chunks_exact(2) {
        if ![
            "--packages",
            "--output",
            "--tag",
            "--sequence",
            "--issued",
            "--expires",
        ]
        .contains(&pair[0].as_str())
            || options.insert(pair[0].as_str(), pair[1].as_str()).is_some()
        {
            return Err("unknown/duplicate manifest option".into());
        }
    }
    let get = |key| options.get(key).copied().ok_or("missing manifest option");
    let tag = get("--tag")?;
    if tag != "v0.3.55" {
        return Err("desktop release tag must match package version v0.3.55".into());
    }
    let sequence = get("--sequence")?.parse::<u64>()?;
    let issued = get("--issued")?.parse::<u64>()?;
    let expires = get("--expires")?.parse::<u64>()?;
    if sequence == 0
        || sequence >= (1 << 53)
        || issued == 0
        || expires <= issued
        || expires - issued > 30 * 86400
    {
        return Err("invalid desktop release freshness metadata".into());
    }
    let root = Path::new(get("--packages")?);
    let mut entries = Vec::new();
    let distros: [&dyn Distro; 4] = [
        &aegis_desktop::distro::ubuntu2404::Ubuntu2404,
        &aegis_desktop::distro::ubuntu2604::Ubuntu2604,
        &aegis_desktop::distro::debian13::Debian13,
        &aegis_desktop::distro::almalinux98::AlmaLinux98,
    ];
    for distro in distros {
        for arch in ["x86_64", "aarch64"] {
            let client = distro.client_package_file(arch);
            let desktop = match distro.package_kind() {
                PackageKind::Deb => format!(
                    "frivane-desktop_0.3.55-16411_{}.{}.deb",
                    if arch == "x86_64" { "amd64" } else { "arm64" },
                    distro.id()
                ),
                PackageKind::Rpm => format!("frivane-desktop-0.3.55-16411.el9.{arch}.rpm"),
            };
            entries.push(json!({"distro": distro.id(), "arch": arch,
                "client": artifact(root, &client)?, "desktop": artifact(root, &desktop)?}));
        }
    }
    let value = json!({"schema": "aegis_desktop_release_manifest_v1", "version": "0.3.55", "tag": tag,
        "sequence": sequence, "issued_at_unix": issued, "expires_at_unix": expires, "packages": entries});
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(get("--output")?)?;
    use std::io::Write;
    file.write_all(&serde_json::to_vec_pretty(&value)?)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn artifact(root: &Path, name: &str) -> Result<Value> {
    let path = root.join(name);
    let meta = fs::symlink_metadata(&path)?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > 512 << 20 {
        return Err("invalid release package".into());
    }
    let hash = format!("{:x}", Sha256::digest(fs::read(path)?));
    Ok(json!({"file": name, "sha256": hash}))
}
