//! Bounded descriptor reads and durable replacement in trusted directories.
use super::{rejected, MAX_DOCUMENT_BYTES};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    path::{Path, PathBuf},
};

#[cfg(not(windows))]
use std::io::Write;

pub(in crate::secure_channel) fn parent(path: &Path, write: bool) -> io::Result<PathBuf> {
    if !cfg!(any(unix, windows)) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "floor custody requires OS file protection",
        ));
    }
    // Darwin's OS-owned /var and /tmp aliases are normalized before checking
    // user-controlled ancestry. No application symlink is followed.
    let mut path = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    #[cfg(target_os = "macos")]
    for alias in ["/var", "/tmp"] {
        if let Ok(rest) = path.strip_prefix(alias) {
            path = Path::new("/private")
                .join(alias.trim_start_matches('/'))
                .join(rest);
            break;
        }
    }
    let _ = &mut path;
    for ancestor in path.parent().ok_or_else(rejected)?.ancestors() {
        if std::fs::symlink_metadata(ancestor)?
            .file_type()
            .is_symlink()
        {
            return Err(rejected());
        }
    }
    if write {
        crate::secret_file::trusted_parent(&path)
    } else {
        crate::secret_file::trusted_read_parent(&path)
    }
}

pub(in crate::secure_channel) fn read_document(path: &Path) -> io::Result<Vec<u8>> {
    read_bounded(path, MAX_DOCUMENT_BYTES)
}

pub(in crate::secure_channel) fn read_bounded(path: &Path, bound: usize) -> io::Result<Vec<u8>> {
    parent(path, false)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        crate::windows_file::reject_reparse_ancestry(path)?;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    validate_document(&file, bound)?;
    let mut bytes = Vec::new();
    file.take(bound as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > bound {
        return Err(rejected());
    }
    Ok(bytes)
}

fn validate_document(file: &File, bound: usize) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > bound as u64 {
        return Err(rejected());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid reads the current effective identity.
        let uid = unsafe { libc::geteuid() };
        if (meta.uid() != 0 && meta.uid() != uid)
            || meta.nlink() != 1
            || !matches!(meta.mode() & 0o7777, 0o600 | 0o644)
        {
            return Err(rejected());
        }
    }
    #[cfg(windows)]
    crate::windows_file::validate_private(file, true)?;
    Ok(())
}

pub(in crate::secure_channel) fn atomic_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let directory = parent(path, true)?;
    #[cfg(windows)]
    {
        let _ = directory;
        crate::windows_file::atomic_write_private(path, bytes, true, false)?;
    }
    #[cfg(not(windows))]
    {
        let mut temporary = tempfile::NamedTempFile::new_in(&directory)?;
        temporary.write_all(bytes)?;
        temporary.as_file().sync_all()?;
        temporary.persist(path).map_err(|error| error.error)?;
        File::open(&directory)?.sync_all()?;
    }
    Ok(())
}
