use super::refused;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

static SERIAL: AtomicU64 = AtomicU64::new(0);

fn owner_ok(meta: &Metadata) -> bool {
    // SAFETY: geteuid has no pointer arguments or side effects.
    meta.uid() == 0 || meta.uid() == unsafe { libc::geteuid() }
}

pub(super) fn checked_directory(path: &Path, create: bool) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(refused());
    }
    let mut current = PathBuf::new();
    for part in path.components() {
        match part {
            Component::RootDir => current.push("/"),
            Component::Normal(name) => current.push(name),
            _ => return Err(refused()),
        }
        let mut created = false;
        if create && current == path {
            match fs::create_dir(&current) {
                Ok(()) => created = true,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error),
            }
        }
        let meta = fs::symlink_metadata(&current)?;
        let sticky_ancestor = current != path && meta.uid() == 0 && meta.mode() & 0o1000 != 0;
        if !meta.is_dir() || !owner_ok(&meta) || (meta.mode() & 0o022 != 0 && !sticky_ancestor) {
            return Err(refused());
        }
        if created {
            fs::set_permissions(&current, fs::Permissions::from_mode(0o755))?;
        }
    }
    Ok(())
}

fn signature(meta: &Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}

pub(super) fn verify_existing(path: &Path, expected: &[u8]) -> io::Result<bool> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let before = file.metadata()?;
    if !before.is_file()
        || before.nlink() != 1
        || !owner_ok(&before)
        || before.mode() & 0o022 != 0
        || before.len() != expected.len() as u64
    {
        return Err(refused());
    }
    let mut actual = Vec::new();
    (&file)
        .take(expected.len() as u64 + 1)
        .read_to_end(&mut actual)?;
    if actual != expected
        || signature(&before) != signature(&file.metadata()?)
        || signature(&before) != signature(&fs::symlink_metadata(path)?)
    {
        return Err(refused());
    }
    Ok(true)
}

struct Temporary {
    path: PathBuf,
    file: File,
}

impl Drop for Temporary {
    fn drop(&mut self) {
        if let (Ok(named), Ok(opened)) = (fs::symlink_metadata(&self.path), self.file.metadata()) {
            if (named.dev(), named.ino()) == (opened.dev(), opened.ino()) {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

pub(super) fn publish_new(path: &Path, data: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(refused)?;
    let name = format!(
        ".legal-{}-{}",
        std::process::id(),
        SERIAL.fetch_add(1, Ordering::Relaxed)
    );
    let temporary = parent.join(name);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)?;
    let mut owned = Temporary {
        path: temporary,
        file,
    };
    owned.file.write_all(data)?;
    owned
        .file
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    owned.file.sync_all()?;
    match fs::hard_link(&owned.path, path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            if verify_existing(path, data)? {
                Ok(())
            } else {
                Err(refused())
            }
        }
        Err(error) => Err(error),
    }
}
