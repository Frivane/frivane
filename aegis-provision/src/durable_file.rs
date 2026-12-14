//! Files on the owner's computer that a later run depends on: the pinned
//! host-key fingerprint, the outcome directory, the client's CA copies.
//! A power cut must leave the old file or the complete new one, never an
//! empty one: new inode, fsync, rename, fsync of the directory.
use ring::rand::SecureRandom;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

/// The order a durable write must keep. Tests record it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    Written,
    FileSynced,
    Renamed,
    DirectorySynced,
}

pub fn write(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    write_observed(path, bytes, mode, &mut |_| {})
}

pub(crate) fn write_observed(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    observe: &mut dyn FnMut(Step),
) -> io::Result<()> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut nonce = [0u8; 8];
    ring::rand::SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| io::Error::other("random"))?;
    let temporary = parent.join(format!(
        ".{}.{}",
        name.to_string_lossy(),
        hex::encode(nonce)
    ));
    let staged = stage(&temporary, bytes, mode, observe).and_then(|()| {
        fs::rename(&temporary, path)?;
        observe(Step::Renamed);
        Ok(())
    });
    if staged.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    staged?;
    sync_directory(parent)?;
    observe(Step::DirectorySynced);
    Ok(())
}

fn stage(
    temporary: &Path,
    bytes: &[u8],
    mode: u32,
    observe: &mut dyn FnMut(Step),
) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(temporary)?;
    file.write_all(bytes)?;
    observe(Step::Written);
    // open's mode is masked by umask; fchmod sets the mode asked for.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    file.sync_all()?;
    observe(Step::FileSynced);
    Ok(())
}

pub(crate) fn sync_directory(directory: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::File::open(directory)?.sync_all()
    }
    // Windows renames with write-through; there is no directory fsync.
    #[cfg(not(unix))]
    {
        let _ = directory;
        Ok(())
    }
}

#[cfg(test)]
#[path = "durable_file_tests.rs"]
mod tests;
