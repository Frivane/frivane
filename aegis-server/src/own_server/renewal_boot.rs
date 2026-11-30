//! The renewal sandbox needs the operation lock to exist at every boot.
//!
//! `/run` is empty after a reboot, and `ReadWritePaths=` of a missing path
//! stops the service before it starts (226/NAMESPACE), so the leaf of a
//! rebooted server was never renewed. systemd-tmpfiles creates the lock before
//! any timer runs. The unit body stays as installed: an optional path would
//! leave `/run` read-only without the lock, a wider `/run` or an unsandboxed
//! ExecStartPre would weaken the service, and a RuntimeDirectory would move
//! the lock away from the one install, update and remove hold.
use anyhow::{ensure, Result};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

pub(super) const FILE: &str = "aegis-own.conf";
pub(super) const DIRECTORY: &str = "/etc/tmpfiles.d";
pub(super) const BODY: &str =
    "# AEGIS own-server: one lock for install, update, remove and renewal.\n\
f /run/aegis-own.lock 0600 root root - -\n";

/// systemd ships the directory; a minimal image may not.
pub(super) fn ensure_directory(path: &Path) -> Result<()> {
    if fs::symlink_metadata(path).is_err() {
        DirBuilder::new().mode(0o755).create(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// Take away only the exact file `install` writes: same bytes, owner, mode,
/// single link, trusted real parents, one generation. Absent is done; anything
/// else is kept and refused.
pub(super) fn remove(path: &Path) -> Result<bool> {
    let named = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        other => other?,
    };
    let parent = aegis_core::secret_file::trusted_parent(path)?;
    ensure!(
        path.parent() == Some(parent.as_path()) && named.is_file(),
        "boot file path is not its own"
    );
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let opened = file.metadata()?;
    ensure!(
        opened.is_file()
            && opened.uid() == unsafe { libc::geteuid() }
            && opened.nlink() == 1
            && opened.mode() & 0o7777 == 0o644
            && opened.len() == BODY.len() as u64,
        "boot file custody differs"
    );
    let mut bytes = Vec::with_capacity(BODY.len() + 1);
    Read::by_ref(&mut file)
        .take(BODY.len() as u64 + 1)
        .read_to_end(&mut bytes)?;
    let generation = |row: &fs::Metadata| (row.dev(), row.ino(), row.ctime(), row.ctime_nsec());
    ensure!(
        bytes == BODY.as_bytes()
            && generation(&named) == generation(&opened)
            && generation(&fs::symlink_metadata(path)?) == generation(&opened),
        "boot file is not the one AEGIS wrote"
    );
    fs::remove_file(path)?;
    aegis_core::secret_file::sync_directory(&parent)?;
    Ok(true)
}

/// The removal step of a whole server; the caller holds the operation lock.
pub(super) fn remove_installed() -> Result<serde_json::Value> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "boot file removal requires root"
    );
    let removed = remove(&Path::new(DIRECTORY).join(FILE))?;
    Ok(
        serde_json::json!({"schema": super::SCHEMA, "action": "remove-boot-file",
        "removed": removed}),
    )
}
