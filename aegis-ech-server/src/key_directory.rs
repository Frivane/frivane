//! Unix descriptor-relative operations inside a checked operator directory.
use anyhow::{ensure, Context, Result};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

// Concurrent mutation by another process of the same UID is outside the threat
// model: that process can replace the key itself. Detectable interference must
// still fail closed and preserve all remaining generations for manual recovery.
pub(crate) struct Directory(File, PathBuf, AtomicBool);

fn owned_file(fd: libc::c_int) -> io::Result<File> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful open/openat returns a new descriptor owned here.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(crate) fn status(file: &File) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: fstat initializes stat on success; file remains open.
    if unsafe { libc::fstat(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstat initialized the complete output.
    Ok(unsafe { stat.assume_init() })
}

pub(crate) fn same(left: &libc::stat, right: &libc::stat) -> bool {
    left.st_dev == right.st_dev && left.st_ino == right.st_ino
}

pub(crate) fn private(stat: &libc::stat) -> Result<()> {
    // SAFETY: geteuid only reads the effective process identity.
    ensure!(
        stat.st_mode & libc::S_IFMT == libc::S_IFREG
            && stat.st_uid == unsafe { libc::geteuid() }
            && stat.st_mode & 0o7777 == 0o600
            && stat.st_nlink == 1,
        "ECH file requires a single-link operator-owned regular file with mode 0600"
    );
    Ok(())
}

fn directory(file: &File, leaf: bool) -> Result<()> {
    let stat = status(file)?;
    // SAFETY: geteuid only reads the effective process identity.
    let uid = unsafe { libc::geteuid() };
    let sticky_root = !leaf && stat.st_uid == 0 && stat.st_mode & 0o1000 != 0;
    ensure!(
        stat.st_mode & libc::S_IFMT == libc::S_IFDIR
            && (stat.st_uid == uid || (!leaf && stat.st_uid == 0))
            && (stat.st_mode & 0o022 == 0 || sticky_root),
        "ECH key directory rejected"
    );
    Ok(())
}

impl Directory {
    pub(crate) fn open(path: &Path) -> Result<Arc<Self>> {
        let parent = aegis_core::secret_file::trusted_parent(path)?;
        // Re-open canonical ancestry one component at a time: an ancestor
        // replaced after trusted_parent cannot redirect an open through a link.
        // SAFETY: the C string is terminated and open returns an owned fd.
        let file = owned_file(unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        })?;
        let mut current = Self(file, parent.clone(), AtomicBool::new(false));
        directory(&current.0, false)?;
        for component in parent.components() {
            if let Component::Normal(name) = component {
                let name = CString::new(name.as_bytes())?;
                current = Self(
                    current.open_file(&name, libc::O_RDONLY | libc::O_DIRECTORY)?,
                    parent.clone(),
                    AtomicBool::new(false),
                );
                directory(&current.0, false)?;
            }
        }
        directory(&current.0, true)?;
        Ok(Arc::new(current))
    }

    pub(crate) fn preserve(&self) {
        self.2.store(true, Ordering::Relaxed);
    }

    pub(crate) fn path(&self) -> &Path {
        &self.1
    }

    pub(crate) fn status(&self) -> io::Result<libc::stat> {
        status(&self.0)
    }

    pub(crate) fn open_file(&self, name: &CStr, flags: libc::c_int) -> io::Result<File> {
        // SAFETY: the directory and NUL-terminated leaf live for the call.
        owned_file(unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        })
    }

    pub(crate) fn inspect(&self, name: &CStr) -> io::Result<Option<libc::stat>> {
        let mut stat = std::mem::MaybeUninit::uninit();
        // SAFETY: live directory, terminated leaf, output initialized on success.
        if unsafe {
            libc::fstatat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
        {
            // SAFETY: successful fstatat initialized the complete output.
            return Ok(Some(unsafe { stat.assume_init() }));
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(error)
        }
    }

    pub(crate) fn matches(&self, name: &CStr, expected: Option<&libc::stat>) -> Result<()> {
        let current = self.inspect(name)?;
        ensure!(
            match (current.as_ref(), expected) {
                (None, None) => true,
                (Some(current), Some(expected)) => {
                    private(current)?;
                    same(current, expected)
                }
                _ => false,
            },
            "ECH directory entry changed"
        );
        Ok(())
    }

    pub(crate) fn rename_new(&self, source: &CStr, destination: &CStr) -> Result<()> {
        self.rename_flags(source, destination, false)
    }

    pub(crate) fn exchange(&self, source: &CStr, destination: &CStr) -> Result<()> {
        self.rename_flags(source, destination, true)
    }

    fn rename_flags(&self, source: &CStr, destination: &CStr, exchange: bool) -> Result<()> {
        // Both operations are single descriptor-relative syscalls. Do not fall
        // back to link/unlink: a process exit there would leave two links.
        #[cfg(target_os = "macos")]
        // SAFETY: both terminated leaves and the checked directory stay live.
        let result = unsafe {
            libc::renameatx_np(
                self.0.as_raw_fd(),
                source.as_ptr(),
                self.0.as_raw_fd(),
                destination.as_ptr(),
                if exchange {
                    libc::RENAME_SWAP
                } else {
                    libc::RENAME_EXCL
                },
            )
        };
        #[cfg(target_os = "linux")]
        // SAFETY: both terminated leaves and the checked directory stay live.
        let result = unsafe {
            libc::renameat2(
                self.0.as_raw_fd(),
                source.as_ptr(),
                self.0.as_raw_fd(),
                destination.as_ptr(),
                if exchange {
                    libc::RENAME_EXCHANGE
                } else {
                    libc::RENAME_NOREPLACE
                },
            )
        };
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            if result != 0 {
                return Err(io::Error::last_os_error()).context("atomic ECH rename failed");
            }
            Ok(())
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (source, destination, exchange);
            Err(io::Error::from(io::ErrorKind::Unsupported))
                .context("atomic ECH publication is unavailable on this platform")
        }
    }

    pub(crate) fn names(&self) -> Result<Vec<CString>> {
        use std::os::fd::IntoRawFd;
        // Open a separate directory description: readdir must not advance the
        // offset of the pinned descriptor used by other operations.
        let file = self.open_file(c".", libc::O_RDONLY | libc::O_DIRECTORY)?;
        let fd = file.into_raw_fd();
        // SAFETY: fd is an owned directory descriptor. fdopendir takes ownership
        // only on success; close it ourselves if the call fails.
        let stream = unsafe { libc::fdopendir(fd) };
        if stream.is_null() {
            let error = io::Error::last_os_error();
            // SAFETY: failed fdopendir did not consume this descriptor.
            unsafe { libc::close(fd) };
            return Err(error.into());
        }
        struct Stream(*mut libc::DIR);
        impl Drop for Stream {
            fn drop(&mut self) {
                // SAFETY: this wrapper uniquely owns the successful fdopendir.
                unsafe { libc::closedir(self.0) };
            }
        }
        let stream = Stream(stream);
        let mut names = Vec::new();
        loop {
            // SAFETY: the live directory stream is used only on this thread.
            let entry = unsafe { libc::readdir(stream.0) };
            if entry.is_null() {
                // Even an interrupted enumeration fails closed: the caller
                // still rejects nlink > 1 and never deletes an unlisted entry.
                break;
            }
            // SAFETY: readdir returned a live dirent with a terminated d_name;
            // copy it before the next readdir can invalidate the pointer.
            names.push(unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_owned());
        }
        Ok(names)
    }

    fn unlink(&self, name: &CStr) -> io::Result<()> {
        // SAFETY: terminated leaf, live directory; flags=0 cannot remove a directory.
        if unsafe { libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn sync(&self) -> io::Result<()> {
        self.0.sync_all()
    }
}

/// Removes only the inode created by this operation, never a substituted entry.
pub(crate) struct Entry {
    pub(crate) file: File,
    pub(crate) name: CString,
    dir: Arc<Directory>,
    remove: bool,
}

impl Entry {
    pub(crate) fn create(dir: &Arc<Directory>, name: CString) -> Result<Self> {
        let file = dir.open_file(&name, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL)?;
        let entry = Self {
            file,
            name,
            dir: Arc::clone(dir),
            remove: true,
        };
        private(&status(&entry.file)?)?;
        Ok(entry)
    }

    pub(crate) fn existing(
        dir: &Arc<Directory>,
        name: CString,
        expected: &libc::stat,
    ) -> Result<Self> {
        let file = dir.open_file(&name, libc::O_RDWR)?;
        let actual = status(&file)?;
        private(&actual)?;
        ensure!(same(&actual, expected), "ECH lock changed during open");
        Ok(Self {
            file,
            name,
            dir: Arc::clone(dir),
            remove: false,
        })
    }

    pub(crate) fn check(&self) -> Result<()> {
        self.dir.matches(&self.name, Some(&status(&self.file)?))
    }

    pub(crate) fn keep(&mut self) {
        self.remove = false;
    }

    pub(crate) fn remove(&mut self) -> Result<()> {
        ensure!(
            self.dir
                .inspect(&self.name)?
                .is_some_and(|stat| status(&self.file).is_ok_and(|opened| same(&stat, &opened))),
            "ECH temporary entry changed"
        );
        self.dir
            .unlink(&self.name)
            .context("remove ECH temporary entry")?;
        self.remove = false;
        Ok(())
    }

    pub(crate) fn publish_new(&mut self, name: CString) -> Result<Self> {
        self.check()?;
        let file = self.file.try_clone()?;
        let expected = status(&file)?;
        #[cfg(test)]
        crate::path_hooks::named("rename-new", &self.name);
        self.dir.rename_new(&self.name, &name)?;
        self.remove = false;
        #[cfg(test)]
        crate::path_hooks::named("new-renamed", &self.name);
        if let Err(error) = self.dir.matches(&name, Some(&expected)) {
            return Err(crate::key_stop::diagnose(
                &self.dir, &name, &expected, None, error,
            ));
        }
        Ok(Self {
            file,
            name,
            dir: Arc::clone(&self.dir),
            remove: true,
        })
    }

    pub(crate) fn replace(&mut self, name: CString, original: &File) -> Result<()> {
        let mut previous = Self {
            file: original.try_clone()?,
            name: self.name.clone(),
            dir: Arc::clone(&self.dir),
            remove: false,
        };
        self.check()?;
        let expected = status(&self.file)?;
        let prior_expected = status(original)?;
        #[cfg(test)]
        crate::path_hooks::named("rename-replace", &self.name);
        // Retain the previous inode until both names are verified. Never swap
        // back on mismatch: that could displace a verified new generation.
        self.dir.exchange(&self.name, &name)?;
        self.remove = false;
        #[cfg(test)]
        crate::path_hooks::named("replace-exchanged", &self.name);
        let checked = self
            .dir
            .matches(&name, Some(&expected))
            .and_then(|()| previous.check())
            .and_then(|()| previous.remove());
        if let Err(error) = checked {
            return Err(crate::key_stop::diagnose(
                &self.dir,
                &name,
                &expected,
                Some(&prior_expected),
                error,
            ));
        }
        self.name = name;
        self.keep();
        Ok(())
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        if self.remove && !self.dir.2.load(Ordering::Relaxed) {
            // Identity comparison is sufficient for cleanup; never follow
            // either a temporary or published name during error unwinding.
            if let (Ok(Some(current)), Ok(opened)) =
                (self.dir.inspect(&self.name), status(&self.file))
            {
                if same(&current, &opened) {
                    let _ = self.dir.unlink(&self.name);
                }
            }
        }
    }
}
