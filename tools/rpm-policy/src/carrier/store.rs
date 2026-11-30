//! Private generation directory. Names are opened from the directory descriptor.
use super::machine::Record;
use crate::{Error, Result};
use std::{
    ffi::CString,
    fs::File,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
};

const LOCK: &str = "lock";
const MANIFEST: &str = "manifest.json";
const NEXT: &str = ".next";

pub struct Halt {
    pub steps: u64,
    stop: Option<u64>,
}

impl Halt {
    pub fn new(stop: Option<u64>) -> Self {
        Self { steps: 0, stop }
    }

    fn gate(&mut self) -> Result<()> {
        self.steps = self.steps.checked_add(1).ok_or(Error::Limit)?;
        if self.stop == Some(self.steps) {
            return Err(Error::Interrupted);
        }
        Ok(())
    }
}

pub struct Ledger {
    dir: File,
    _lock: File,
    record: Option<Record>,
    uid: u32,
    gid: u32,
}

impl Ledger {
    pub fn open(store: &Path, uid: u32, gid: u32, check_parents: bool) -> Result<Self> {
        let dir = ensure_leaf(store, uid, gid, check_parents)?;
        let lock = hold_lock(&dir, uid, gid)?;
        if names(&dir)?.iter().any(|name| !allowed(name)) {
            return Err(Error::Ownership);
        }
        let record = read_manifest(&dir, uid, gid)?;
        if let Some(record) = &record {
            record.check()?;
        }
        Ok(Self {
            dir,
            _lock: lock,
            record,
            uid,
            gid,
        })
    }

    pub fn record(&self) -> Option<&Record> {
        self.record.as_ref()
    }

    pub fn commit(&mut self, next: &Record, halt: &mut Halt) -> Result<()> {
        next.check()?;
        if self
            .record
            .as_ref()
            .is_some_and(|cur| next.generation <= cur.generation)
        {
            return Err(Error::Ownership);
        }
        halt.gate()?;
        let found = names(&self.dir)?;
        if found.iter().any(|name| !allowed(name)) {
            return Err(Error::Ownership);
        }
        if found.iter().any(|name| name == NEXT) {
            remove_next(&self.dir, self.uid, self.gid)?;
        }
        let bytes = serde_json::to_vec(next).map_err(|_| Error::Format)?;
        if bytes.len() > 65536 {
            return Err(Error::Limit);
        }
        write_next(&self.dir, &bytes, self.uid, self.gid)?;
        halt.gate()?;
        rename_next(&self.dir)?;
        let loaded = read_manifest(&self.dir, self.uid, self.gid)?.ok_or(Error::Changed)?;
        if loaded != *next {
            return Err(Error::Changed);
        }
        self.record = Some(loaded);
        Ok(())
    }
}

fn ensure_leaf(store: &Path, uid: u32, gid: u32, check_parents: bool) -> Result<File> {
    let parent = store.parent().ok_or(Error::Ownership)?;
    let leaf = leaf_name(store)?;
    let parent_fd = walk(parent, uid, gid, check_parents)?;
    let created = mkdir_at(&parent_fd, &leaf);
    let dir = open_dir_at(&parent_fd, &leaf)?;
    let meta = dir.metadata()?;
    if meta.uid() != uid || meta.gid() != gid || meta.mode() & 0o077 != 0 {
        return Err(Error::Ownership);
    }
    if created {
        sync_fd(&parent_fd)?;
    }
    Ok(dir)
}

fn walk(path: &Path, uid: u32, gid: u32, check_parents: bool) -> Result<File> {
    if !path.is_absolute() {
        return Err(Error::Ownership);
    }
    let mut opened = open_raw(c"/".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY)?;
    let mut last = path.components().skip(1).count();
    for part in path.components().skip(1) {
        last -= 1;
        let name = CString::new(part.as_os_str().as_bytes()).map_err(|_| Error::Format)?;
        if name.as_bytes() == b"." || name.as_bytes() == b".." {
            return Err(Error::Ownership);
        }
        opened = open_at(
            &opened,
            &name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )?;
        let meta = opened.metadata()?;
        let strict = check_parents || last == 0;
        if strict && (meta.uid() != uid || meta.gid() != gid || meta.mode() & 0o6022 != 0) {
            return Err(Error::Ownership);
        }
    }
    Ok(opened)
}

fn hold_lock(dir: &File, uid: u32, gid: u32) -> Result<File> {
    let name = CString::new(LOCK).map_err(|_| Error::Format)?;
    let flags = libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let file = open_at_mode(dir, &name, flags, 0o600)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != uid
        || meta.gid() != gid
        || meta.mode() & 0o777 != 0o600
        || flock_exclusive(&file).is_err()
    {
        return Err(Error::Lock);
    }
    Ok(file)
}

fn allowed(name: &str) -> bool {
    matches!(name, LOCK | MANIFEST | NEXT)
}

pub fn ensure_dir(parent: &Path, leaf: &str, uid: u32, gid: u32) -> Result<()> {
    if leaf.is_empty() || leaf.contains('/') || leaf == "." || leaf == ".." {
        return Err(Error::Format);
    }
    let parent_fd = walk(parent, uid, gid, true)?;
    let name = CString::new(leaf).map_err(|_| Error::Format)?;
    let _ = mkdir_at(&parent_fd, &name);
    let dir = open_dir_at(&parent_fd, &name)?;
    let meta = dir.metadata()?;
    if meta.uid() != uid || meta.gid() != gid || meta.mode() & 0o077 != 0 {
        return Err(Error::Ownership);
    }
    sync_fd(&parent_fd)
}

fn read_manifest(dir: &File, uid: u32, gid: u32) -> Result<Option<Record>> {
    let Some((mut file, before)) = open_leaf(dir, MANIFEST)? else {
        return Ok(None);
    };
    if !before.is_file()
        || before.nlink() != 1
        || before.uid() != uid
        || before.gid() != gid
        || before.mode() & 0o022 != 0
        || before.len() > 65536
    {
        return Err(Error::Ownership);
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(65537)
        .read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if after.ino() != before.ino() || bytes.len() as u64 != before.len() {
        return Err(Error::Changed);
    }
    Ok(Some(
        serde_json::from_slice(&bytes).map_err(|_| Error::Format)?,
    ))
}

fn remove_next(dir: &File, uid: u32, gid: u32) -> Result<()> {
    let Some((file, meta)) = open_leaf(dir, NEXT)? else {
        return Ok(());
    };
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != uid
        || meta.gid() != gid
        || meta.mode() & 0o777 != 0o600
        || meta.len() > 65536
    {
        return Err(Error::Ownership);
    }
    unlink_at(dir, NEXT)?;
    sync_fd(dir)?;
    drop(file);
    Ok(())
}

fn write_next(dir: &File, bytes: &[u8], uid: u32, gid: u32) -> Result<()> {
    let name = CString::new(NEXT).map_err(|_| Error::Format)?;
    let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mut file = open_at_mode(dir, &name, flags, 0o600)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    let meta = file.metadata()?;
    if meta.uid() != uid
        || meta.gid() != gid
        || meta.mode() & 0o777 != 0o600
        || meta.len() != bytes.len() as u64
    {
        return Err(Error::Changed);
    }
    Ok(())
}

fn rename_next(dir: &File) -> Result<()> {
    let from = CString::new(NEXT).map_err(|_| Error::Format)?;
    let to = CString::new(MANIFEST).map_err(|_| Error::Format)?;
    let result =
        unsafe { libc::renameat(dir.as_raw_fd(), from.as_ptr(), dir.as_raw_fd(), to.as_ptr()) };
    if result != 0 {
        return Err(Error::Io);
    }
    sync_fd(dir)
}

fn names(dir: &File) -> Result<Vec<String>> {
    // A duplicate shares the read position; every listing starts afresh.
    let dup = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dup < 0 {
        return Err(Error::Io);
    }
    let handle = unsafe { libc::fdopendir(dup) };
    if handle.is_null() {
        unsafe { libc::close(dup) };
        return Err(Error::Io);
    }
    let mut found = Vec::new();
    loop {
        unsafe { *libc::__errno_location() = 0 };
        let entry = unsafe { libc::readdir(handle) };
        if entry.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe { libc::closedir(handle) };
            if err.raw_os_error().unwrap_or(0) != 0 {
                return Err(Error::Io);
            }
            return Ok(found);
        }
        let text = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        let Ok(name) = text.to_str() else {
            unsafe { libc::closedir(handle) };
            return Err(Error::Ownership);
        };
        if name != "." && name != ".." {
            found.push(name.to_string());
        }
    }
}

fn mkdir_at(dir: &File, leaf: &CString) -> bool {
    unsafe { libc::mkdirat(dir.as_raw_fd(), leaf.as_ptr(), 0o700) == 0 }
}

fn open_dir_at(dir: &File, leaf: &CString) -> Result<File> {
    open_at(
        dir,
        leaf,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )
}

fn open_leaf(dir: &File, leaf: &str) -> Result<Option<(File, std::fs::Metadata)>> {
    let name = CString::new(leaf).map_err(|_| Error::Format)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return if std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(Error::Io)
        };
    }
    let file = owned(fd)?;
    let meta = file.metadata()?;
    Ok(Some((file, meta)))
}

fn unlink_at(dir: &File, leaf: &str) -> Result<()> {
    let name = CString::new(leaf).map_err(|_| Error::Format)?;
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(Error::Io);
    }
    Ok(())
}

fn flock_exclusive(file: &File) -> Result<()> {
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(Error::Lock);
    }
    Ok(())
}

fn sync_fd(file: &File) -> Result<()> {
    file.sync_all().map_err(|_| Error::Io)
}

fn leaf_name(path: &Path) -> Result<CString> {
    let name = path.file_name().ok_or(Error::Ownership)?;
    if name == "." || name == ".." || name.as_bytes().contains(&b'/') {
        return Err(Error::Ownership);
    }
    CString::new(name.as_bytes()).map_err(|_| Error::Format)
}

fn open_raw(path: *const libc::c_char, flags: libc::c_int) -> Result<File> {
    let fd = unsafe { libc::open(path, flags | libc::O_CLOEXEC) };
    owned(fd)
}

fn open_at(dir: &File, name: &CString, flags: libc::c_int) -> Result<File> {
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC) };
    owned(fd)
}

fn open_at_mode(dir: &File, name: &CString, flags: libc::c_int, mode: libc::c_int) -> Result<File> {
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC,
            mode,
        )
    };
    owned(fd)
}

fn owned(fd: libc::c_int) -> Result<File> {
    if fd < 0 {
        return Err(Error::Io);
    }
    // SAFETY: open/openat returned a new descriptor, and this File closes it.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;

pub fn parent_of_store() -> &'static Path {
    Path::new(super::STORE_PARENT)
}

pub fn store_path() -> PathBuf {
    parent_of_store().join(super::STORE_DIR)
}
