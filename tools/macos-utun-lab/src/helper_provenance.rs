//! F73: protected readonly executable + held filesystem identity, not a signing grant.
use std::{
    ffi::{CString, OsString},
    fs::{File, Metadata, OpenOptions},
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path},
};
#[cfg(target_os = "macos")]
use std::{os::unix::ffi::OsStringExt, path::PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Identity(u64, u64, u64, i64, i64, i64, i64);
fn identity(row: &Metadata) -> Identity {
    Identity(
        row.dev(),
        row.ino(),
        row.len(),
        row.mtime(),
        row.mtime_nsec(),
        row.ctime(),
        row.ctime_nsec(),
    )
}
pub(super) fn token(row: &Metadata) -> String {
    let Identity(d, i, n, m, mn, c, cn) = identity(row);
    format!("{d}:{i}:{n}:{m}:{mn}:{c}:{cn}")
}
fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "helper provenance refused")
}
fn directory(file: &File, owner: u32) -> io::Result<()> {
    let row = file.metadata()?;
    if !row.is_dir() || row.uid() != owner || row.mode() & 0o022 != 0 {
        return Err(refused());
    }
    super::acl_admission::no_acl(file)
}
fn child(parent: &File, name: &std::ffi::OsStr, flags: i32) -> io::Result<File> {
    let name = CString::new(name.as_encoded_bytes()).map_err(|_| refused())?;
    // SAFETY: retained directory and NUL-terminated component remain live.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned one newly owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(super) struct PinnedHelper {
    directories: Vec<File>,
    edges: Vec<(usize, OsString, Identity)>,
    file: File,
    leaf: OsString,
    owner: u32,
    expected: String,
}

impl PinnedHelper {
    pub(super) fn current() -> io::Result<Self> {
        let args: Vec<_> = std::env::args().collect();
        let slots: Vec<_> = args
            .iter()
            .enumerate()
            .filter(|(_, a)| a.as_str() == "--helper-identity")
            .collect();
        if slots.len() != 1 {
            return Err(refused());
        }
        let expected = args
            .get(slots[0].0 + 1)
            .filter(|v| v.len() <= 256)
            .ok_or_else(refused)?;
        Self::open_at(&std::env::current_exe()?, expected, 0, Path::new("/"))
    }

    fn open_at(path: &Path, expected: &str, owner: u32, anchor: &Path) -> io::Result<Self> {
        let relative = path.strip_prefix(anchor).map_err(|_| refused())?;
        let parts: Vec<_> = relative
            .components()
            .map(|p| match p {
                Component::Normal(p) => Ok(p.to_owned()),
                _ => Err(refused()),
            })
            .collect::<io::Result<_>>()?;
        if !path.is_absolute() || parts.is_empty() || parts.len() > 64 {
            return Err(refused());
        }
        let base = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(anchor)?;
        directory(&base, owner)?;
        let mut directories = vec![base];
        let mut edges = Vec::new();
        for name in &parts[..parts.len() - 1] {
            let parent = directories.len() - 1;
            let file = child(
                &directories[parent],
                name,
                libc::O_RDONLY | libc::O_DIRECTORY,
            )?;
            directory(&file, owner)?;
            edges.push((parent, name.clone(), identity(&file.metadata()?)));
            directories.push(file);
        }
        let leaf = parts.last().unwrap().clone();
        let file = child(directories.last().unwrap(), &leaf, libc::O_RDONLY)?;
        let pinned = Self {
            directories,
            edges,
            file,
            leaf,
            owner,
            expected: expected.to_owned(),
        };
        pinned.recheck()?;
        Ok(pinned)
    }

    pub(super) fn recheck(&self) -> io::Result<()> {
        for (parent, name, expected) in &self.edges {
            let named = child(
                &self.directories[*parent],
                name,
                libc::O_RDONLY | libc::O_DIRECTORY,
            )?;
            directory(&named, self.owner)?;
            if identity(&named.metadata()?) != *expected {
                return Err(refused());
            }
        }
        let row = self.file.metadata()?;
        super::acl_admission::no_acl(&self.file)?;
        if !row.is_file()
            || row.uid() != self.owner
            || row.nlink() != 1
            || row.mode() & 0o7222 != 0
            || row.mode() & 0o111 == 0
            || row.len() == 0
            || row.len() > 128 * 1024 * 1024
            || token(&row) != self.expected
        {
            return Err(refused());
        }
        let named = child(self.directories.last().unwrap(), &self.leaf, libc::O_RDONLY)?;
        if identity(&named.metadata()?) != identity(&row) {
            return Err(refused());
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub(super) fn verify_pid(&self, pid: libc::pid_t) -> io::Result<()> {
        self.recheck()?;
        if pid <= 0 {
            return Err(refused());
        }
        let mut bytes = [0u8; 4096];
        // SAFETY: proc_pidpath writes at most the supplied live output capacity.
        if unsafe { libc::proc_pidpath(pid, bytes.as_mut_ptr().cast(), bytes.len() as u32) } <= 0 {
            return Err(io::Error::last_os_error());
        }
        let end = bytes.iter().position(|b| *b == 0).ok_or_else(refused)?;
        let path = PathBuf::from(OsString::from_vec(bytes[..end].to_vec()));
        let actual = Self::open_at(&path, &self.expected, 0, Path::new("/"))?;
        self.verify_image(&actual)?;
        self.recheck()
    }

    #[cfg(any(target_os = "macos", test))]
    fn verify_image(&self, actual: &Self) -> io::Result<()> {
        if identity(&actual.file.metadata()?) != identity(&self.file.metadata()?) {
            return Err(refused());
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "helper_provenance_tests.rs"]
mod tests;
