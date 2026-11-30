use crate::{need, refused};
use std::ffi::{CStr, CString};
use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::MetadataExt;

const READ: i32 = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;

pub struct Root {
    root: File,
    uid: u32,
    gid: u32,
}

pub fn openat(parent: RawFd, name: &str, flags: i32) -> io::Result<File> {
    let name = CString::new(name).map_err(|_| refused())?;
    let fd = unsafe { libc::openat(parent, name.as_ptr(), flags) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

pub(crate) fn identity(meta: &Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

pub(crate) fn generation(meta: &Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (
        meta.dev(),
        meta.ino(),
        meta.size(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}

impl Root {
    pub fn owner_ids(&self) -> (u32, u32) {
        (self.uid, self.gid)
    }

    pub fn system() -> io::Result<Self> {
        Ok(Self {
            root: openat(libc::AT_FDCWD, "/", READ | libc::O_DIRECTORY)?,
            uid: 0,
            gid: 0,
        })
    }

    /// The same custody below another directory owned by the current identity.
    pub fn rooted(root: File) -> Self {
        Self {
            root,
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        }
    }

    #[cfg(test)]
    pub(crate) fn fixture(path: &std::path::Path) -> Self {
        Self {
            root: File::open(path).unwrap(),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        }
    }

    pub(crate) fn trusted(&self, meta: &Metadata, directory: bool) -> io::Result<()> {
        need(meta.uid() == self.uid && meta.gid() == self.gid)?;
        if directory {
            need(meta.is_dir() && meta.mode() & 0o022 == 0)
        } else {
            self.trusted_mode(meta, 0o600)
        }
    }

    pub(crate) fn trusted_mode(&self, meta: &Metadata, mode: u32) -> io::Result<()> {
        need(
            meta.uid() == self.uid
                && meta.gid() == self.gid
                && meta.is_file()
                && meta.mode() & 0o7777 == mode
                && meta.nlink() == 1,
        )
    }

    pub fn parent<'a>(&self, logical: &'a str) -> io::Result<(File, &'a str)> {
        need(logical.starts_with('/') && !logical.ends_with('/'))?;
        let mut parts = logical[1..].split('/').collect::<Vec<_>>();
        need(
            parts
                .iter()
                .all(|p| !p.is_empty() && *p != "." && *p != ".."),
        )?;
        let leaf = parts.pop().ok_or_else(refused)?;
        let mut parent = self.root.try_clone()?;
        self.trusted(&parent.metadata()?, true)?;
        for part in parts {
            parent = openat(parent.as_raw_fd(), part, READ | libc::O_DIRECTORY)?;
            self.trusted(&parent.metadata()?, true)?;
        }
        Ok((parent, leaf))
    }

    pub fn open(&self, logical: &str) -> io::Result<File> {
        self.open_mode(logical, 0o600)
    }

    pub(crate) fn open_mode(&self, logical: &str, mode: u32) -> io::Result<File> {
        let (parent, leaf) = self.parent(logical)?;
        let file = openat(parent.as_raw_fd(), leaf, READ)?;
        self.trusted_mode(&file.metadata()?, mode)?;
        Ok(file)
    }

    pub fn absent(&self, logical: &str) -> io::Result<bool> {
        let result = self.parent(logical).and_then(|(parent, leaf)| {
            // O_PATH observes the symlink itself. A dangling link is present.
            openat(
                parent.as_raw_fd(),
                leaf,
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        });
        match result {
            Ok(_) => Ok(false),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(error),
        }
    }

    pub fn read(&self, logical: &str, maximum: u64) -> io::Result<Vec<u8>> {
        self.read_mode(logical, maximum, 0o600)
    }

    pub(crate) fn read_mode(&self, logical: &str, maximum: u64, mode: u32) -> io::Result<Vec<u8>> {
        let file = self.open_mode(logical, mode)?;
        let before = file.metadata()?;
        need(before.size() <= maximum)?;
        let mut raw = Vec::new();
        (&file).take(maximum + 1).read_to_end(&mut raw)?;
        #[cfg(test)]
        tests::after_read();
        let named = self.open_mode(logical, mode)?;
        need(
            raw.len() as u64 == before.size()
                && generation(&before) == generation(&file.metadata()?)
                && generation(&before) == generation(&named.metadata()?),
        )?;
        Ok(raw)
    }

    pub(crate) fn names(&self, logical: &str) -> io::Result<Vec<String>> {
        let directory = match self.parent(&format!("{logical}/.entries")) {
            Ok((directory, _)) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let fd = unsafe { libc::fcntl(directory.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let stream = unsafe { libc::fdopendir(fd) };
        if stream.is_null() {
            unsafe { libc::close(fd) };
            return Err(io::Error::last_os_error());
        }
        let result = (|| {
            let mut names = Vec::new();
            loop {
                unsafe { *libc::__errno_location() = 0 };
                let entry = unsafe { libc::readdir(stream) };
                if entry.is_null() {
                    need(unsafe { *libc::__errno_location() } == 0)?;
                    names.sort();
                    return Ok(names);
                }
                let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
                let name = name.to_str().map_err(|_| refused())?;
                if name == "." || name == ".." {
                    continue;
                }
                need(names.len() < 4096)?;
                names.push(name.to_owned());
            }
        })();
        unsafe { libc::closedir(stream) };
        result
    }
}

#[cfg(test)]
#[path = "tests/file_tests.rs"]
mod tests;
