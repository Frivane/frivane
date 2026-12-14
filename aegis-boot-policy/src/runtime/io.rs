use crate::{
    files::{generation, identity, openat, Root},
    need, refused,
};
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};

pub(super) struct Directory {
    pub file: File,
    logical: String,
}

fn name(value: &str) -> io::Result<CString> {
    CString::new(value).map_err(|_| refused())
}

pub(super) fn mkdir(root: &Root, logical: &str) -> io::Result<Directory> {
    let (parent, leaf) = root.parent(logical)?;
    let leaf = name(leaf)?;
    let result = unsafe { libc::mkdirat(parent.as_raw_fd(), leaf.as_ptr(), 0o700) };
    if result < 0 {
        need(io::Error::last_os_error().kind() == io::ErrorKind::AlreadyExists)?;
    }
    if result == 0 {
        parent.sync_all()?;
    }
    let file = openat(
        parent.as_raw_fd(),
        leaf.to_str().map_err(|_| refused())?,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    )?;
    root.trusted(&file.metadata()?, true)?;
    use std::os::unix::fs::MetadataExt;
    need(file.metadata()?.mode() & 0o7777 == 0o700)?;
    let directory = Directory {
        file,
        logical: logical.to_owned(),
    };
    directory.revalidate(root)?;
    Ok(directory)
}

impl Directory {
    pub(super) fn revalidate(&self, root: &Root) -> io::Result<()> {
        let (named, _) = root.parent(&format!("{}/.identity", self.logical))?;
        root.trusted(&self.file.metadata()?, true)?;
        need(identity(&named.metadata()?) == identity(&self.file.metadata()?))
    }
}

pub(super) struct Temporary<'a> {
    directory: &'a File,
    pub file: File,
    name: CString,
}

impl<'a> Temporary<'a> {
    pub(super) fn create(directory: &'a File, mode: u32) -> io::Result<Self> {
        let mut random = [0u8; 16];
        need(
            unsafe { libc::getrandom(random.as_mut_ptr().cast(), random.len(), 0) }
                == random.len() as isize,
        )?;
        let leaf = name(&format!(".removal-runtime-{}", super::hex(&random)))?;
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                leaf.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let temporary = Self {
            directory,
            file,
            name: leaf,
        };
        need(unsafe { libc::fchmod(temporary.file.as_raw_fd(), mode) } == 0)?;
        #[cfg(test)]
        super::tests::internal_step("created");
        Ok(temporary)
    }

    pub(super) fn publish(&self, leaf: &str, replace: bool) -> io::Result<()> {
        let leaf = name(leaf)?;
        self.file.sync_all()?;
        #[cfg(test)]
        super::tests::internal_step("publish-file-synced");
        let result = unsafe {
            if replace {
                libc::renameat(
                    self.directory.as_raw_fd(),
                    self.name.as_ptr(),
                    self.directory.as_raw_fd(),
                    leaf.as_ptr(),
                )
            } else {
                crate::linux_fs::renameat2(
                    self.directory.as_raw_fd(),
                    self.name.as_ptr(),
                    self.directory.as_raw_fd(),
                    leaf.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            }
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        #[cfg(test)]
        super::tests::internal_step("renamed");
        self.directory.sync_all()?;
        #[cfg(test)]
        super::tests::internal_step("directory-synced");
        Ok(())
    }
}

impl Drop for Temporary<'_> {
    fn drop(&mut self) {
        unsafe { libc::unlinkat(self.directory.as_raw_fd(), self.name.as_ptr(), 0) };
        let _ = self.directory.sync_all();
    }
}

pub(super) fn lock(root: &Root) -> io::Result<File> {
    let file = root.open(crate::lease::LOCKS[2])?;
    need(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0)?;
    revalidate_lock(root, &file)?;
    Ok(file)
}

pub(super) fn revalidate_lock(root: &Root, file: &File) -> io::Result<()> {
    let named = root.open(crate::lease::LOCKS[2])?;
    need(identity(&file.metadata()?) == identity(&named.metadata()?))?;
    need(unsafe { libc::flock(named.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0)?;
    need(io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK))
}

pub(super) fn save_owner(root: &Root, before: &[u8], after: &[u8]) -> io::Result<()> {
    let (parent, leaf) = root.parent(crate::state::MANIFEST)?;
    let current = root.open(crate::state::MANIFEST)?;
    let meta = current.metadata()?;
    need(root.read(crate::state::MANIFEST, 4 << 20)? == before)?;
    let mut temporary = Temporary::create(&parent, 0o600)?;
    temporary.file.write_all(after)?;
    #[cfg(test)]
    super::tests::internal_step("owner-written");
    temporary.file.sync_all()?;
    #[cfg(test)]
    super::tests::internal_step("owner-file-synced");
    let (again, _) = root.parent(crate::state::MANIFEST)?;
    need(
        identity(&parent.metadata()?) == identity(&again.metadata()?)
            && generation(&root.open(crate::state::MANIFEST)?.metadata()?) == generation(&meta)
            && root.read(crate::state::MANIFEST, 4 << 20)? == before,
    )?;
    temporary.publish(leaf, true)
}

pub(super) fn duplicate(raw: RawFd) -> io::Result<File> {
    need(
        raw >= 3 && unsafe { libc::fcntl(raw, libc::F_GETFL) } & libc::O_ACCMODE == libc::O_RDONLY,
    )?;
    let fd = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}
