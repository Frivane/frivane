//! Durable files below trusted root-owned directories.

use super::{need, refused};
use aegis_boot_policy::custody::{openat, Root};
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

const EXECUTABLE_LIMIT: u64 = 256 << 20;

fn name(leaf: &str) -> io::Result<CString> {
    CString::new(leaf).map_err(|_| refused())
}

fn checked(result: i32) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Create one directory level; an existing one must already be trusted.
pub(crate) fn directory(root: &Root, logical: &str, mode: u32) -> io::Result<()> {
    let (parent, leaf) = root.parent(logical)?;
    let leaf = name(leaf)?;
    match checked(unsafe { libc::mkdirat(parent.as_raw_fd(), leaf.as_ptr(), mode) }) {
        Ok(()) => parent.sync_all()?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    // The walk proves the owner, the type and the mode of the new last level.
    root.parent(&format!("{logical}/.entries")).map(|_| ())
}

pub(crate) fn write(root: &Root, logical: &str, raw: &[u8], mode: u32) -> io::Result<()> {
    publish(root, logical, mode, |file| file.write_all(raw))
}

pub(crate) fn copy(root: &Root, logical: &str, source: &File, mode: u32) -> io::Result<()> {
    let size = source.metadata()?.size();
    need(size > 0 && size <= EXECUTABLE_LIMIT)?;
    publish(root, logical, mode, |file| {
        need(io::copy(&mut source.take(EXECUTABLE_LIMIT), file)? == size)
    })
}

fn publish(
    root: &Root,
    logical: &str,
    mode: u32,
    fill: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let (parent, leaf) = root.parent(logical)?;
    replaceable(root, logical)?;
    let staged = format!(".{leaf}.staged");
    unlink(&parent, &staged)?;
    let leaf = name(leaf)?;
    let staged = name(&staged)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            staged.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut file = unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(fd) };
    fill(&mut file)?;
    checked(unsafe { libc::fchmod(file.as_raw_fd(), mode) })?;
    file.sync_all()?;
    checked(unsafe {
        libc::renameat(
            parent.as_raw_fd(),
            staged.as_ptr(),
            parent.as_raw_fd(),
            leaf.as_ptr(),
        )
    })?;
    parent.sync_all()
}

/// Only our own regular file or nothing may be replaced or removed.
fn replaceable(root: &Root, logical: &str) -> io::Result<bool> {
    if root.absent(logical)? {
        return Ok(false);
    }
    let (parent, leaf) = root.parent(logical)?;
    let file = openat(
        parent.as_raw_fd(),
        leaf,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
    )?;
    let meta = file.metadata()?;
    need(meta.is_file() && meta.nlink() == 1 && (meta.uid(), meta.gid()) == root.owner_ids())?;
    Ok(true)
}

fn unlink(parent: &File, leaf: &str) -> io::Result<()> {
    let leaf = name(leaf)?;
    match checked(unsafe { libc::unlinkat(parent.as_raw_fd(), leaf.as_ptr(), 0) }) {
        Ok(()) => parent.sync_all(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Remove one fixed barrier name (a file, or the enable link of a unit).
pub(crate) fn remove(root: &Root, logical: &str) -> io::Result<()> {
    match root.parent(logical) {
        Ok((parent, leaf)) => {
            unlink(&parent, &format!(".{leaf}.staged"))?;
            unlink(&parent, leaf)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// A directory that still has another owner's file stays.
pub(crate) fn remove_empty(root: &Root, logical: &str) -> io::Result<()> {
    let (parent, leaf) = match root.parent(logical) {
        Ok(found) => found,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let leaf = name(leaf)?;
    match checked(unsafe { libc::unlinkat(parent.as_raw_fd(), leaf.as_ptr(), libc::AT_REMOVEDIR) })
    {
        Ok(()) => parent.sync_all(),
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ENOENT | libc::ENOTEMPTY | libc::EEXIST)
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// The enable links written by systemctl become durable before the disarm.
pub(crate) fn sync(root: &Root) -> io::Result<()> {
    let (parent, _) = root.parent("/etc/systemd/system/.entries")?;
    checked(unsafe { libc::syncfs(parent.as_raw_fd()) })
}
