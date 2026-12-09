//! Minimal durable anti-rollback state, separate from the replaceable signed
//! document. A stable lock serializes independent objects and processes. The
//! owner must protect this directory and retain both files across upgrades.
use super::super::kx_floor_paths::FloorPaths;
use super::{custody, rejected, RevisionMemory};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    path::{Path, PathBuf},
};

const MAX_STATE_BYTES: u64 = 16 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u8,
    memory: RevisionMemory,
}

pub(in crate::secure_channel) fn state_path(document: &Path) -> PathBuf {
    suffixed(document, ".state")
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    name.into()
}

/// The document is read under the same lock as its high-water mark. Admission
/// waits for durable state even when the negotiated group will be refused.
#[cfg(test)]
pub(in crate::secure_channel) fn minimum(document: &Path, ca: &[u8], now: u64) -> io::Result<u8> {
    minimum_at(
        &FloorPaths {
            document: document.to_owned(),
            state: state_path(document),
        },
        ca,
        now,
    )
}

pub(in crate::secure_channel) fn minimum_at(
    paths: &FloorPaths,
    ca: &[u8],
    now: u64,
) -> io::Result<u8> {
    let (_lock, mut state) = lock_state(paths, ca)?;
    let state_path = &paths.state;
    let bytes = match custody::read_document(&paths.document) {
        Ok(bytes) => bytes,
        Err(error) => {
            if state.memory.observe_read_failure(now) {
                persist(state_path, &state)?;
            }
            return Err(error);
        }
    };
    let result = state.memory.accept(&bytes, ca, now);
    persist(state_path, &state)?;
    // Dropping the lock after the fsync keeps a restarted process from seeing
    // an admitted revision whose mark was not committed yet.
    result
}

/// Validate a candidate against accepted facts without observing activation or
/// changing the active profile. Delivery alone is not receipt acceptance.
pub(in crate::secure_channel) fn validate_staged(
    paths: &FloorPaths,
    document: &[u8],
    ca: &[u8],
    now: u64,
) -> io::Result<()> {
    paths.validate()?;
    custody::parent(&paths.document, false)?;
    custody::parent(&paths.state, true)?;
    let mut memory = match private_options().open(paths.lock_path()) {
        Ok(lock) => {
            private_file(&lock)?;
            lock.try_lock_shared().map_err(|_| rejected())?;
            let mut state = read_state(&paths.state)?;
            if state.version != 1 {
                return Err(rejected());
            }
            state.memory.validate(ca)?;
            // Validate while this shared lock still serializes with admission.
            return state.memory.stage(document, ca, now);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match std::fs::symlink_metadata(&paths.state) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => RevisionMemory::default(),
                _ => return Err(rejected()),
            }
        }
        Err(error) => return Err(error),
    };
    memory.stage(document, ca, now)
}

fn lock_state(paths: &FloorPaths, ca: &[u8]) -> io::Result<(File, State)> {
    paths.validate()?;
    custody::parent(&paths.state, true)?;
    let state_path = &paths.state;
    let lock_path = paths.lock_path();
    let (lock, created) = match create_lock(&lock_path) {
        Ok(file) => (file, true),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            (private_options().open(&lock_path)?, false)
        }
        Err(error) => return Err(error),
    };
    private_file(&lock)?;
    lock.try_lock().map_err(|_| rejected())?;
    let state = match read_state(state_path) {
        Ok(state) => state,
        Err(error) if error.kind() == io::ErrorKind::NotFound && created => State {
            version: 1,
            memory: RevisionMemory::default(),
        },
        Err(error) => return Err(error),
    };
    if state.version != 1 {
        return Err(rejected());
    }
    state.memory.validate(ca)?;
    if created {
        lock.sync_all()?;
    }
    Ok((lock, state))
}

fn read_state(path: &Path) -> io::Result<State> {
    let file = private_options().open(path)?;
    private_file(&file)?;
    let mut bytes = Vec::new();
    file.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(rejected());
    }
    serde_json::from_slice(&bytes).map_err(|_| rejected())
}

fn create_lock(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        crate::windows_file::create_private_file(path, false)
    }
    #[cfg(not(windows))]
    {
        private_options().create_new(true).open(path)
    }
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options
}

fn private_file(file: &File) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_STATE_BYTES {
        return Err(rejected());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o7777 != 0o600
            || meta.nlink() != 1
        {
            return Err(rejected());
        }
    }
    #[cfg(windows)]
    crate::windows_file::validate_private(file, true)?;
    Ok(())
}

fn persist(path: &Path, state: &State) -> io::Result<()> {
    let bytes = serde_json::to_vec(state).map_err(|_| rejected())?;
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(rejected());
    }
    custody::atomic_private(path, &bytes)
}
