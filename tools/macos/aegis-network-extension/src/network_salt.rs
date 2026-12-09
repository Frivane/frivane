//! Persistent network-key salt under the provider's private App Group memory.
//! Installed once at boot, before captures and the path monitor. Refusal keeps
//! both the salt and failover memory in RAM for this provider process.
use std::{
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::OnceLock,
    time::SystemTime,
};

static PERSISTENT: OnceLock<[u8; 32]> = OnceLock::new();

pub(crate) fn load(directory: &Path, now: SystemTime) -> io::Result<[u8; 32]> {
    if !crate::carrier_memory::admitted(directory) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    match std::fs::symlink_metadata(directory.join("network-salt")) {
        Ok(metadata) if metadata.mode() & 0o7777 != 0o600 => {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    let salt = aegis_client::carrier_session::network_salt(directory, now)
        .map_err(|_| io::Error::from(io::ErrorKind::PermissionDenied))?;
    // The shared writer publishes by rename. Make both its data and the
    // directory entry durable before installing the salt in the monitor.
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(directory.join("network-salt"))?
        .sync_all()?;
    aegis_core::secret_file::sync_directory(directory)?;
    if aegis_client::carrier_session::stored_network_salt(directory).ok() != Some(salt) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(salt)
}

pub(crate) fn install(directory: &Path) -> io::Result<()> {
    let salt = load(directory, SystemTime::now())?;
    PERSISTENT
        .set(salt)
        .map_err(|_| io::ErrorKind::AlreadyExists.into())
}

pub(crate) fn process() -> &'static [u8; 32] {
    static SALT: OnceLock<[u8; 32]> = OnceLock::new();
    SALT.get_or_init(|| {
        if let Some(salt) = PERSISTENT.get() {
            return *salt;
        }
        let mut salt = [0; 32];
        // SAFETY: the owned buffer has exactly the size passed to arc4random_buf.
        unsafe { libc::arc4random_buf(salt.as_mut_ptr().cast(), salt.len()) };
        salt
    })
}

#[cfg(test)]
#[path = "network_salt_tests.rs"]
mod tests;
