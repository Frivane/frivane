//! Held directory descriptors: no privileged path comes from the caller.
use crate::Result;
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

pub struct Directory {
    fd: File,
    owner: u32,
}

impl Directory {
    pub fn open(path: &Path, owner: u32, create: bool) -> Result<Self> {
        if !path.is_absolute() {
            return Err("absolute directory required".into());
        }
        let mut fd = File::open("/")?;
        for part in path.components() {
            let Component::Normal(part) = part else {
                continue;
            };
            let name = CString::new(part.as_encoded_bytes())?;
            if create {
                // SAFETY: held directory and a NUL-terminated single component.
                let rc = unsafe { libc::mkdirat(fd.as_raw_fd(), name.as_ptr(), 0o700) };
                if rc != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
                    return Err(std::io::Error::last_os_error().into());
                }
            }
            // SAFETY: nofollow traversal of the held parent, descriptor owned below.
            let raw = unsafe {
                libc::openat(
                    fd.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if raw < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            // SAFETY: openat returned a new owned descriptor.
            fd = unsafe { File::from_raw_fd(raw) };
            let meta = fd.metadata()?;
            if meta.uid() != owner || meta.mode() & 0o022 != 0 {
                return Err("unsafe directory custody".into());
            }
        }
        Ok(Self { fd, owner })
    }

    pub fn file(&self, name: &str, create: bool) -> Result<File> {
        let name = leaf(name)?;
        let flags = libc::O_RDWR
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | libc::O_NONBLOCK
            | if create {
                libc::O_CREAT | libc::O_EXCL
            } else {
                0
            };
        // SAFETY: held directory and validated leaf; nofollow and exclusive creation.
        let raw = unsafe { libc::openat(self.fd.as_raw_fd(), name.as_ptr(), flags, 0o600) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: openat returned a new owned descriptor.
        let file = unsafe { File::from_raw_fd(raw) };
        let m = file.metadata()?;
        if !m.is_file() || m.uid() != self.owner || m.nlink() != 1 || m.mode() & 0o777 != 0o600 {
            return Err("unsafe file custody".into());
        }
        Ok(file)
    }

    pub fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
        let file = self.file(name, false)?;
        let mut bytes = Vec::new();
        file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err("file exceeds size limit".into());
        }
        Ok(bytes)
    }

    pub fn write(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let temp = format!(".{name}.next");
        // A left-over temporary file is never followed or reused.
        self.remove(&temp)?;
        let mut file = self.file(&temp, true)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        let from = leaf(&temp)?;
        let to = leaf(name)?;
        // SAFETY: both names are leaves in one protected held directory.
        if unsafe {
            libc::renameat(
                self.fd.as_raw_fd(),
                from.as_ptr(),
                self.fd.as_raw_fd(),
                to.as_ptr(),
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        self.fd.sync_all()?;
        Ok(())
    }

    pub fn remove(&self, name: &str) -> Result<()> {
        let name = leaf(name)?;
        // SAFETY: removes only a validated directory entry, never follows it.
        if unsafe { libc::unlinkat(self.fd.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(error.into());
            }
        }
        self.fd.sync_all()?;
        Ok(())
    }

    pub fn lock(&self) -> Result<File> {
        let file = match self.file("lock", true) {
            Ok(f) => f,
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists) =>
            {
                self.file("lock", false)?
            }
            Err(e) => return Err(e),
        };
        // SAFETY: valid owned descriptor; dropping it releases the lock.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("another Frivane operation is running".into());
        }
        Ok(file)
    }
}

fn leaf(name: &str) -> Result<CString> {
    if name.is_empty() || name.contains('/') || matches!(name, "." | "..") {
        return Err("invalid leaf".into());
    }
    Ok(CString::new(name)?)
}
