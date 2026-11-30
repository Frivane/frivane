//! Fixed product layout; no unsigned upload/inline interpreter fallback.
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub(super) const REGISTRY: &str = "/var/lib/aegis-own/registry.json";
const BINARY: &str = "/opt/aegis-own/bin/aegis-server";

#[derive(Deserialize)]
struct State {
    schema: String,
    binary_sha256: String,
    registry_format: String,
    profile_sha256: String,
}

pub(super) struct Installed {
    pub(super) authority: crate::enrollment_service::AuthorityConfig,
    pub(super) authority_context: String,
    pub(super) relay_certificate: std::path::PathBuf,
}

#[derive(Deserialize)]
struct Relay {
    cert: std::path::PathBuf,
}

pub(super) fn load() -> Result<Installed> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "own-server lifecycle requires the VPS owner/root"
    );
    ensure!(
        matches!(fs::symlink_metadata("/var/lib/aegis-own/journal.json"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound),
        "own-server install/update transaction pending; recover it before lifecycle actions"
    );
    let state: State =
        serde_json::from_slice(&read(Path::new("/var/lib/aegis-own/state.json"), 65536)?)?;
    ensure!(
        state.schema == "aegis-own-v1"
            && (state.registry_format == "aegis-device-registry-v2"
                || state.registry_format == aegis_own_server_policy::manifest::GUARDED_FORMAT),
        "own-server state requires a compatible signed package update"
    );
    ensure!(
        std::env::current_exe()?.canonicalize()? == Path::new(BINARY),
        "use the installed signed own-server binary"
    );
    let binary = read(Path::new(BINARY), 256 * 1024 * 1024)?;
    ensure!(
        hex::encode(Sha256::digest(binary)) == state.binary_sha256,
        "installed own-server binary differs from its committed package state"
    );
    let raw = read(Path::new("/etc/aegis-own/authority.toml"), 65536)?;
    let authority: crate::enrollment_service::AuthorityConfig =
        toml::from_str(std::str::from_utf8(&raw)?)
            .context("own-server authority config invalid")?;
    ensure!(
        authority.issuer.registry == Path::new(REGISTRY)
            && authority.issuer.profile_sha256 == state.profile_sha256,
        "own-server authority differs from installed registry/profile"
    );
    let relay: Relay = toml::from_str(std::str::from_utf8(&read(
        Path::new("/etc/aegis-own/server.toml"),
        65536,
    )?)?)?;
    Ok(Installed {
        authority,
        authority_context: hex::encode(Sha256::digest(raw)),
        relay_certificate: relay.cert,
    })
}

pub(super) fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let parent = path.parent().context("own-server path has no parent")?;
    ensure!(
        path.is_absolute() && parent.canonicalize()? == parent,
        "own-server source path aliased"
    );
    for ancestor in parent.ancestors() {
        let row = fs::symlink_metadata(ancestor)?;
        ensure!(
            row.is_dir() && row.uid() == 0 && row.mode() & 0o022 == 0,
            "own-server source ancestry refused"
        );
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let before = file.metadata()?;
    ensure!(
        before.is_file()
            && before.uid() == 0
            && before.nlink() == 1
            && before.mode() & 0o022 == 0
            && before.len() <= limit,
        "own-server source custody refused"
    );
    let mut bytes = Vec::new();
    file.by_ref().take(limit + 1).read_to_end(&mut bytes)?;
    let stamp = |m: &fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    ensure!(
        bytes.len() as u64 <= limit
            && stamp(&before) == stamp(&file.metadata()?)
            && stamp(&before) == stamp(&fs::symlink_metadata(path)?),
        "own-server source generation changed"
    );
    Ok(bytes)
}
