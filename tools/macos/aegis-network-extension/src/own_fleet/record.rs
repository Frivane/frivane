//! Descriptor-relative private records. The directory is the admitted App Group
//! child; publication fsyncs a new 0600 inode before rename and directory sync.
use std::{
    ffi::CString,
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
};

pub(super) fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "fleet record refused")
}

fn leaf(name: &str) -> io::Result<CString> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(refused());
    }
    CString::new(name).map_err(|_| refused())
}

pub(super) fn open(parent: &File, name: &str, flags: i32, mode: u32) -> io::Result<File> {
    let name = leaf(name)?;
    // SAFETY: parent is held, name is one NUL-terminated leaf; successful fd
    // ownership passes to File exactly once.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            mode,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(super) fn private(file: &File, uid: u32) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != uid || meta.nlink() != 1 || meta.mode() & 0o7777 != 0o600 {
        return Err(refused());
    }
    Ok(())
}

pub(super) fn read(parent: &File, name: &str, uid: u32, cap: usize) -> io::Result<Option<Vec<u8>>> {
    let file = match open(parent, name, libc::O_RDONLY, 0) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    private(&file, uid)?;
    if file.metadata()?.len() > cap as u64 {
        return Err(refused());
    }
    let mut bytes = Vec::new();
    file.take(cap as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > cap {
        return Err(refused());
    }
    Ok(Some(bytes))
}

pub(super) fn publish(
    parent: &File,
    name: &str,
    uid: u32,
    bytes: &[u8],
    replace: bool,
) -> io::Result<()> {
    if read(parent, name, uid, 256 * 1024)?.is_some() != replace {
        return Err(refused());
    }
    let mut nonce = [0u8; 16];
    // SAFETY: owned output buffer, size matches.
    unsafe { libc::arc4random_buf(nonce.as_mut_ptr().cast(), nonce.len()) };
    let temporary = format!(".write-{:032x}", u128::from_ne_bytes(nonce));
    let mut file = open(
        parent,
        &temporary,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )?;
    let temp = leaf(&temporary)?;
    let target = leaf(name)?;
    let result = (|| {
        private(&file, uid)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        let flags = if replace { 0 } else { libc::RENAME_EXCL };
        // SAFETY: both single leaves are relative to the retained directory.
        if unsafe {
            libc::renameatx_np(
                parent.as_raw_fd(),
                temp.as_ptr(),
                parent.as_raw_fd(),
                target.as_ptr(),
                flags,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        parent.sync_all()
    })();
    // SAFETY: removes only this call's unpredictable temporary leaf.
    unsafe { libc::unlinkat(parent.as_raw_fd(), temp.as_ptr(), 0) };
    result
}
