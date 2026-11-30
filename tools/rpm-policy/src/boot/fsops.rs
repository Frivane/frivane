//! Directory-descriptor operations. Public paths are published with NOREPLACE.
use super::fault::Fault;
use crate::{sha256, Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Stamp {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub bytes: u64,
    pub sha256: String,
}

impl Stamp {
    // virtio's block major is chosen when the driver registers and is not stable
    // across boots. The open directory and the inode identify the file.
    pub(crate) fn identifies(&self, live: &Stamp, directory_dev: u64) -> bool {
        live.dev == directory_dev
            && self.ino == live.ino
            && self.mode == live.mode
            && self.bytes == live.bytes
            && self.sha256 == live.sha256
    }
}

pub(crate) struct Dir {
    fd: File,
    path: PathBuf,
    id: (u64, u64),
    uid: u32,
    gid: u32,
}

pub(crate) struct Anonymous {
    file: File,
    pub stamp: Stamp,
}

fn fd_file(fd: libc::c_int) -> Result<File> {
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: a successful open/openat returns a new descriptor owned here.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn name(s: &str) -> Result<CString> {
    if s.is_empty()
        || s.len() > 255
        || s == "."
        || s == ".."
        || s.contains('/')
        || s.bytes().any(|b| b < 32 || b == 127)
    {
        return Err(Error::Format);
    }
    CString::new(s).map_err(|_| Error::Format)
}

impl Dir {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_for(path, 0, 0, true)
    }

    fn open_for(path: &Path, uid: u32, gid: u32, parents: bool) -> Result<Self> {
        if !path.is_absolute() {
            return Err(Error::Ownership);
        }
        let mut opened = fd_file(unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        })?;
        for part in path.components().skip(1) {
            let part = part.as_os_str().as_bytes();
            if part == b".." || part == b"." {
                return Err(Error::Ownership);
            }
            let leaf = CString::new(part).map_err(|_| Error::Format)?;
            opened = fd_file(unsafe {
                libc::openat(
                    opened.as_raw_fd(),
                    leaf.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            })?;
            let m = opened.metadata()?;
            if parents && (m.uid() != uid || m.gid() != gid || m.mode() & 0o6022 != 0) {
                return Err(Error::Ownership);
            }
        }
        let m = opened.metadata()?;
        if m.uid() != uid || m.gid() != gid || m.mode() & 0o6022 != 0 {
            return Err(Error::Ownership);
        }
        Ok(Self {
            fd: opened,
            path: path.into(),
            id: (m.dev(), m.ino()),
            uid,
            gid,
        })
    }

    #[cfg(test)]
    pub fn fixture(path: &Path) -> Result<Self> {
        Self::open_for(
            path,
            unsafe { libc::geteuid() },
            unsafe { libc::getegid() },
            false,
        )
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn id(&self) -> (u64, u64) {
        self.id
    }

    pub fn check(&self) -> Result<()> {
        let m = fs::symlink_metadata(&self.path)?;
        if !m.is_dir()
            || (m.dev(), m.ino()) != self.id
            || m.uid() != self.uid
            || m.gid() != self.gid
            || m.mode() & 0o6022 != 0
        {
            return Err(Error::Changed);
        }
        Ok(())
    }

    pub fn sync(&self, fault: &mut Fault) -> Result<()> {
        self.fd.sync_all()?;
        fault.after("fsync_directory");
        self.check()
    }

    pub fn read(&self, leaf: &str, maximum: u64) -> Result<(Vec<u8>, Stamp)> {
        self.check()?;
        let leaf = name(leaf)?;
        let mut f = fd_file(unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                leaf.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        })?;
        let a = f.metadata()?;
        if !a.is_file()
            || a.len() > maximum
            || a.nlink() != 1
            || a.uid() != self.uid
            || a.gid() != self.gid
            || a.mode() & 0o7022 != 0
        {
            return Err(Error::Ownership);
        }
        let mut bytes = Vec::new();
        Read::by_ref(&mut f)
            .take(maximum + 1)
            .read_to_end(&mut bytes)?;
        let b = f.metadata()?;
        let p = fs::symlink_metadata(self.path.join(leaf.to_str().map_err(|_| Error::Format)?))?;
        let identity = |m: &fs::Metadata| {
            (
                m.dev(),
                m.ino(),
                m.len(),
                m.mode(),
                m.uid(),
                m.gid(),
                m.nlink(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
            )
        };
        if identity(&a) != identity(&b)
            || identity(&b) != identity(&p)
            || bytes.len() as u64 != a.len()
        {
            return Err(Error::Changed);
        }
        self.check()?;
        let stamp = Stamp {
            dev: a.dev(),
            ino: a.ino(),
            mode: a.mode(),
            bytes: a.len(),
            sha256: sha256(&bytes),
        };
        Ok((bytes, stamp))
    }

    pub fn matches(&self, leaf: &str, expected: &Stamp) -> Result<()> {
        if !expected.identifies(&self.read(leaf, 128 << 20)?.1, self.id.0) {
            return Err(Error::Changed);
        }
        Ok(())
    }

    pub fn absent(&self, leaf: &str) -> Result<bool> {
        self.check()?;
        name(leaf)?;
        match fs::symlink_metadata(self.path.join(leaf)) {
            Ok(_) => Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(e.into()),
        }
    }

    pub fn anonymous(&self, bytes: &[u8], mode: u32, fault: &mut Fault) -> Result<Anonymous> {
        self.check()?;
        if bytes.len() > 128 << 20 || mode & !0o777 != 0 || mode & 0o022 != 0 {
            return Err(Error::Ownership);
        }
        let mut f = fd_file(unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                c".".as_ptr(),
                libc::O_RDWR | libc::O_TMPFILE | libc::O_CLOEXEC,
                mode,
            )
        })?;
        fault.after("open_anonymous_file");
        let mut offset = 0;
        while offset < bytes.len() {
            let n = f.write(&bytes[offset..bytes.len().min(offset + (4 << 20))])?;
            if n == 0 {
                return Err(Error::Io);
            }
            offset += n;
            fault.after("write_private_file");
        }
        f.sync_all()?;
        fault.after("fsync_private_file");
        f.seek(SeekFrom::Start(0))?;
        let mut read = Vec::new();
        Read::by_ref(&mut f)
            .take(128 << 20)
            .read_to_end(&mut read)?;
        let m = f.metadata()?;
        if read != bytes
            || m.mode() & 0o777 != mode
            || m.nlink() != 0
            || m.uid() != self.uid
            || m.gid() != self.gid
        {
            return Err(Error::Changed);
        }
        Ok(Anonymous {
            file: f,
            stamp: Stamp {
                dev: m.dev(),
                ino: m.ino(),
                mode: m.mode(),
                bytes: m.len(),
                sha256: sha256(bytes),
            },
        })
    }

    pub fn link(&self, leaf: &str, file: &Anonymous, fault: &mut Fault) -> Result<()> {
        self.check()?;
        let n = name(leaf)?;
        if file.file.metadata()?.nlink() != 0 || file.stamp.dev != self.id.0 {
            return Err(Error::Changed);
        }
        let mut result = unsafe {
            libc::linkat(
                file.file.as_raw_fd(),
                c"".as_ptr(),
                self.fd.as_raw_fd(),
                n.as_ptr(),
                libc::AT_EMPTY_PATH,
            )
        };
        if result != 0
            && matches!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM | libc::ENOENT)
            )
        {
            let fd_path = CString::new(format!("/proc/self/fd/{}", file.file.as_raw_fd()))
                .map_err(|_| Error::Format)?;
            result = unsafe {
                libc::linkat(
                    libc::AT_FDCWD,
                    fd_path.as_ptr(),
                    self.fd.as_raw_fd(),
                    n.as_ptr(),
                    libc::AT_SYMLINK_FOLLOW,
                )
            };
        }
        if result != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        fault.after("link_anonymous_noreplace");
        self.sync(fault)?;
        self.matches(leaf, &file.stamp)
    }

    pub fn create(&self, leaf: &str, bytes: &[u8], mode: u32, fault: &mut Fault) -> Result<Stamp> {
        let file = self.anonymous(bytes, mode, fault)?;
        self.link(leaf, &file, fault)?;
        Ok(file.stamp)
    }

    pub fn child(&self, leaf: &str) -> Result<Dir> {
        self.check()?;
        let n = name(leaf)?;
        let fd = fd_file(unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                n.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
        let m = fd.metadata()?;
        if m.uid() != self.uid || m.gid() != self.gid || m.mode() & 0o6022 != 0 {
            return Err(Error::Ownership);
        }
        Ok(Dir {
            fd,
            path: self.path.join(leaf),
            id: (m.dev(), m.ino()),
            uid: self.uid,
            gid: self.gid,
        })
    }

    pub fn mkdir(&self, leaf: &str, fault: &mut Fault) -> Result<Dir> {
        self.check()?;
        let n = name(leaf)?;
        if unsafe { libc::mkdirat(self.fd.as_raw_fd(), n.as_ptr(), 0o700) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        fault.after("mkdir_private");
        self.sync(fault)?;
        self.child(leaf)
    }

    pub fn publish_child(
        &self,
        from: &str,
        to: &str,
        id: (u64, u64),
        fault: &mut Fault,
    ) -> Result<Dir> {
        if self.child(from)?.id() != id {
            return Err(Error::Changed);
        }
        let a = name(from)?;
        let b = name(to)?;
        if unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                self.fd.as_raw_fd(),
                a.as_ptr(),
                self.fd.as_raw_fd(),
                b.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        fault.after("publish_owner_directory");
        self.sync(fault)?;
        let d = self.child(to)?;
        if d.id() != id {
            return Err(Error::Changed);
        }
        Ok(d)
    }

    pub fn lock(&self, leaf: &str, stamp: &Stamp) -> Result<File> {
        self.matches(leaf, stamp)?;
        let n = name(leaf)?;
        let fd = fd_file(unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                n.as_ptr(),
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
        let m = fd.metadata()?;
        if m.ino() != stamp.ino
            || m.dev() != self.id.0
            || unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
        {
            return Err(Error::Lock);
        }
        self.matches(leaf, stamp)?;
        Ok(fd)
    }

    pub fn rename_to(
        &self,
        from: &str,
        target: &Dir,
        to: &str,
        expected: &Stamp,
        fault: &mut Fault,
    ) -> Result<()> {
        self.matches(from, expected)?;
        target.check()?;
        let a = name(from)?;
        let b = name(to)?;
        let r = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                self.fd.as_raw_fd(),
                a.as_ptr(),
                target.fd.as_raw_fd(),
                b.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if r != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        fault.after("rename_noreplace");
        self.sync(fault)?;
        target.sync(fault)?;
        target.matches(to, expected)
    }

    pub fn replace_manifest(
        &self,
        from: &str,
        to: &str,
        old: &Stamp,
        new: &Stamp,
        fault: &mut Fault,
    ) -> Result<()> {
        self.matches(from, new)?;
        self.matches(to, old)?;
        let a = name(from)?;
        let b = name(to)?;
        if unsafe {
            libc::renameat(
                self.fd.as_raw_fd(),
                a.as_ptr(),
                self.fd.as_raw_fd(),
                b.as_ptr(),
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        fault.after("replace_manifest");
        self.sync(fault)?;
        self.matches(to, new)
    }

    pub fn remove(&self, leaf: &str, expected: &Stamp, fault: &mut Fault) -> Result<()> {
        self.matches(leaf, expected)?;
        let n = name(leaf)?;
        if unsafe { libc::unlinkat(self.fd.as_raw_fd(), n.as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        fault.after("unlink_owned_private_file");
        self.sync(fault)
    }
}

#[cfg(test)]
#[path = "fsops_tests.rs"]
mod tests;
