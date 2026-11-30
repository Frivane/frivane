//! One public file is the entire commit: crash leaves either old or new leaf.
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};

pub(super) fn publish(path: &Path, expected: &[u8], replacement: &[u8]) -> io::Result<()> {
    if expected.is_empty()
        || replacement.is_empty()
        || expected.len() > 65536
        || replacement.len() > 65536
    {
        return Err(refused());
    }
    let parent = aegis_core::secret_file::trusted_parent(path)?;
    let mut source = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let before = source.metadata()?;
    if !before.is_file()
        || before.uid() != unsafe { libc::geteuid() }
        || before.nlink() != 1
        || before.mode() & 0o7022 != 0
        || before.len() > 65536
    {
        return Err(refused());
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut source)
        .take(65537)
        .read_to_end(&mut bytes)?;
    if bytes != expected {
        return Err(refused());
    }
    let mut stage = tempfile::NamedTempFile::new_in(&parent)?;
    let stage_info = stage.as_file().metadata()?;
    if (stage_info.uid(), stage_info.gid()) != (before.uid(), before.gid())
        && unsafe { libc::fchown(stage.as_file().as_raw_fd(), before.uid(), before.gid()) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    stage
        .as_file()
        .set_permissions(fs::Permissions::from_mode(before.mode() & 0o777))?;
    stage.write_all(replacement)?;
    stage.as_file().sync_all()?;
    if stamp(&before) != stamp(&source.metadata()?)
        || stamp(&before) != stamp(&fs::symlink_metadata(path)?)
    {
        return Err(refused());
    }
    stage.persist(path).map_err(|error| error.error)?;
    aegis_core::secret_file::sync_directory(&parent)
}

fn stamp(m: &fs::Metadata) -> (u64, u64, u64, u64, u32, u32, u32, i64, i64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.nlink(),
        m.len(),
        m.uid(),
        m.gid(),
        m.mode(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}

fn refused() -> io::Error {
    io::Error::other("public certificate publication generation/custody refused")
}

#[cfg(test)]
mod tests;
