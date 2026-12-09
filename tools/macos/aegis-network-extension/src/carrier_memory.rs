//! B-06 v46: the provider's on-disk carrier memory.
//!
//! The failover controller `carrier_failover` keeps for each admitted
//! profile is loaded from, and written to, one file per profile in a
//! private directory of the provider's App Group container:
//! `<container>/carrier-memory/<64 hex>.json`. The file I/O is
//! aegis-client's `carrier_session::{load_memory, store_memory}`: no link
//! is followed, only a regular file is read, the read is bounded before it
//! is parsed, a write is a new 0600 file with a random name renamed over
//! the old one, and only exact memory file names are ever removed. The file
//! holds carrier indexes, breaker levels and the salted network key: no
//! address, name or route.
//!
//! The directory is created once, at provider boot, before system-extension
//! mode, the XPC listener and any capture exist: creating it changes the
//! container's own generation (its mtime), which a held capture refuses;
//! files written below it change only the memory directory. It must be a
//! real directory (not a link) owned by the provider's euid with mode 0700,
//! re-checked before every load and store. Anything refused leaves the
//! controller in RAM only, as before v46: the memory never gates a session,
//! adds a carrier or changes a refusal.
use std::{
    ffi::CString,
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::{Path, PathBuf},
};

/// The memory directory's leaf in the App Group container.
pub(crate) const DIRECTORY: &str = "carrier-memory";

fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "carrier memory refused")
}

/// A real directory (never a link) of `uid`, mode 0700 exactly.
fn private(meta: &std::fs::Metadata, uid: u32) -> bool {
    meta.file_type().is_dir() && meta.uid() == uid && meta.mode() & 0o7777 == 0o700
}

/// Create `<container>/carrier-memory` (0700) for `uid`, or admit the one
/// that exists, and return its path. The container is admitted as a
/// capture admits it (`HeldContainer`: canonical absolute path, every
/// ancestor root- or `uid`-owned and writable by its owner only, a held
/// descriptor that names that path); the leaf is created and opened
/// through that descriptor without following a link, and must be a
/// private directory of `uid` that the path still names.
pub(crate) fn prepare_directory(container: &Path, uid: u32) -> io::Result<PathBuf> {
    let held = crate::app_group::HeldContainer::open(container, uid)?;
    let leaf = CString::new(DIRECTORY).map_err(|_| refused())?;
    // SAFETY: a fixed NUL-terminated leaf below the held directory.
    if unsafe { libc::mkdirat(held.file().as_raw_fd(), leaf.as_ptr(), 0o700) } != 0
        && io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST)
    {
        return Err(refused());
    }
    // SAFETY: as above; O_NOFOLLOW refuses a link in its place.
    let raw = unsafe {
        libc::openat(
            held.file().as_raw_fd(),
            leaf.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(refused());
    }
    // SAFETY: a descriptor openat just returned, owned from here on.
    let opened = unsafe { File::from_raw_fd(raw) }.metadata()?;
    if !private(&opened, uid) {
        return Err(refused());
    }
    held.revalidate_identity()?;
    let path = held.path().join(DIRECTORY);
    let named = std::fs::symlink_metadata(&path).map_err(|_| refused())?;
    if !private(&named, uid) || named.dev() != opened.dev() || named.ino() != opened.ino() {
        return Err(refused());
    }
    Ok(path)
}

/// Install the provider's memory directory once: `prepare_directory`, then
/// aegis-client's `install_carrier_memory_directory` (a second install is
/// refused). Stable refusal codes only: no path.
pub(crate) fn install(container: &Path, uid: u32) -> Result<(), &'static str> {
    let path = prepare_directory(container, uid).map_err(|_| "carrier_memory_directory_refused")?;
    crate::network_salt::install(&path).map_err(|_| "carrier_memory_salt_refused")?;
    if !aegis_client::carrier_session::install_carrier_memory_directory(&path) {
        return Err("carrier_memory_already_installed");
    }
    Ok(())
}

/// The installed memory directory, if any (`admitted` is checked again at
/// each load and store).
pub(crate) fn directory() -> Option<PathBuf> {
    aegis_client::carrier_session::installed_memory_directory()
}

/// Whether `path` is still a real directory of this euid with mode 0700.
pub(crate) fn admitted(path: &Path) -> bool {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    std::fs::symlink_metadata(path).is_ok_and(|meta| private(&meta, uid))
}

#[cfg(test)]
#[path = "carrier_memory_tests.rs"]
pub(crate) mod tests;
