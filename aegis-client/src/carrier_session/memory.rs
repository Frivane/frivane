//! Частная ограниченная память носителей и соль отпечатка сети.
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::load_memory_inner;
#[cfg(windows)]
pub use windows::{private_directory, store_memory};

static INSTALLED_MEMORY_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Directory for the Linux client's on-disk carrier memory (otherwise the
/// install state directory when it exists). It is read only by the client's
/// relay module; another process, such as the macOS extension, passes its own
/// directory to [`load_memory`] and [`store_memory`]. A second call is refused.
pub fn install_carrier_memory_directory(path: &Path) -> bool {
    #[cfg(windows)]
    let prepared = windows::private_directory(path);
    #[cfg(not(windows))]
    let prepared = std::fs::create_dir_all(path).is_ok();
    prepared && INSTALLED_MEMORY_DIR.set(path.to_path_buf()).is_ok()
}

pub fn installed_memory_directory() -> Option<PathBuf> {
    INSTALLED_MEMORY_DIR.get().cloned()
}

/// Most carrier memory files kept in one directory (one file per profile).
pub const MAX_MEMORY_FILES: usize = 32;

/// The memory file was refused: unreadable, not a regular file, a link,
/// oversized, or not a file this pool accepts. It carries no path or content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("carrier memory refused")]
pub struct MemoryRefused;

/// `<dir>/<64 lowercase hex of the profile identity>.json`. Only names of this
/// exact form are read, replaced or trimmed. Сброс и ротация также удаляют
/// временные файлы памяти и соли с точными именами писателя.
pub fn memory_file(dir: &Path, identity: &[u8; 32]) -> PathBuf {
    dir.join(format!("{}.json", hex::encode(identity)))
}

fn is_memory_file_name(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    name.strip_suffix(".json").is_some_and(|stem| {
        stem.len() == 64
            && stem
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// Load the profile's memory into `controller`. `Ok(false)`: no file. A file
/// that is a link, a FIFO or other non-regular file, larger than
/// [`MAX_MEMORY_BYTES`](aegis_core::brain::carrier_failover::MAX_MEMORY_BYTES)
/// or refused by the import is removed and the controller keeps its state.
pub fn load_memory(
    dir: &Path,
    identity: &[u8; 32],
    controller: &mut aegis_core::brain::carrier_failover::CarrierFailover,
    now: std::time::Instant,
) -> Result<bool, MemoryRefused> {
    let result = load_memory_inner(dir, identity, controller, now);
    use aegis_explain::{emit, Decision, Metrics, Module, Reason};
    let status = match result {
        Ok(true) => None, // Успешный импорт уже объясняет core.
        Ok(false) => Some((Decision::Missing, Reason::MemoryAbsent)),
        Err(_) => Some((Decision::Rejected, Reason::MemoryRefused)),
    };
    if let Some((decision, reason)) = status {
        emit(Module::Memory, decision, reason, Metrics::default());
    }
    result
}

#[cfg(not(windows))]
fn load_memory_inner(
    dir: &Path,
    identity: &[u8; 32],
    controller: &mut aegis_core::brain::carrier_failover::CarrierFailover,
    now: std::time::Instant,
) -> Result<bool, MemoryRefused> {
    use aegis_core::brain::carrier_failover::MAX_MEMORY_BYTES;
    use std::io::Read;
    let path = memory_file(dir, identity);
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // No link is followed, and opening a FIFO does not wait for a writer.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if !meta.file_type().is_file() => return Err(reset(&path)),
        _ => {}
    }
    let file = match options.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(reset(&path)),
    };
    match file.metadata() {
        Ok(meta) if private_memory_file(&meta) => {}
        _ => return Err(reset(&path)),
    }
    let mut bytes = Vec::new();
    let limit = u64::try_from(MAX_MEMORY_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    if file.take(limit).read_to_end(&mut bytes).is_err() || bytes.len() > MAX_MEMORY_BYTES {
        return Err(reset(&path));
    }
    controller
        .import_memory(&bytes, now)
        .map_err(|_| reset(&path))?;
    // Удалить просроченные строки и с диска; возраст живых строк сохраняется.
    // Снимок публикуется только при старте владельца профиля и при изменениях.
    if controller.remembered_networks() == 0 {
        std::fs::remove_file(&path).map_err(|_| MemoryRefused)?;
    } else {
        store_memory(dir, identity, controller, now)?;
    }
    Ok(true)
}

#[cfg(not(windows))]
fn private_memory_file(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: geteuid не имеет предусловий.
        let owner = unsafe { libc::geteuid() };
        meta.file_type().is_file()
            && meta.nlink() == 1
            && meta.uid() == owner
            && meta.permissions().mode() & 0o7777 == 0o600
    }
    #[cfg(not(unix))]
    {
        meta.file_type().is_file()
    }
}

#[cfg(not(windows))]
fn reset(path: &Path) -> MemoryRefused {
    let _ = std::fs::remove_file(path);
    MemoryRefused
}

/// Replace the profile's memory file with `controller`'s memory. A new 0600
/// file with a random name is created exclusively (no link is followed),
/// written whole and renamed over the memory file, so a reader sees the old
/// file or the new one. At most [`MAX_MEMORY_FILES`] memory files are kept;
/// the oldest go first.
#[cfg(not(windows))]
pub fn store_memory(
    dir: &Path,
    identity: &[u8; 32],
    controller: &aegis_core::brain::carrier_failover::CarrierFailover,
    now: std::time::Instant,
) -> Result<(), MemoryRefused> {
    use std::io::Write;
    let bytes = controller.export_memory(now).map_err(|_| MemoryRefused)?;
    let path = memory_file(dir, identity);
    trim_memory_files(dir, &path);
    let temporary = dir.join(format!(
        ".{}.{:016x}.tmp",
        hex::encode(identity),
        rand::random::<u64>()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let written = options.open(&temporary).and_then(|mut file| {
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, &path)
    });
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
        return Err(MemoryRefused);
    }
    aegis_explain::emit(
        aegis_explain::Module::Memory,
        aegis_explain::Decision::Saved,
        aegis_explain::Reason::StateChanged,
        aegis_explain::Metrics {
            count: controller.remembered_networks(),
            ..aegis_explain::Metrics::default()
        },
    );
    Ok(())
}

fn trim_memory_files(dir: &Path, keep: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path == keep || !is_memory_file_name(&entry.file_name()) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            continue;
        }
        files.push((meta.modified().ok(), path));
    }
    if files.len() < MAX_MEMORY_FILES {
        return;
    }
    files.sort_by_key(|(modified, _)| *modified);
    let excess = files.len() + 1 - MAX_MEMORY_FILES;
    for (_, path) in files.into_iter().take(excess) {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(any(unix, windows))]
const NETWORK_SALT_NAME: &str = "network-salt";
#[cfg(unix)]
const NETWORK_SALT_LEN: usize = 40;
/// A stored salt older than this is replaced and the memory records are removed.
pub const NETWORK_SALT_ROTATION: Duration = Duration::from_secs(30 * 24 * 60 * 60);

#[cfg(unix)]
enum SaltRead {
    Missing,
    Stale,
    Refused,
}

/// The 32-byte network salt in `dir/network-salt`, or a refusal.
///
/// The file is mode 0600. A missing file is created with `O_NOFOLLOW`,
/// `create_new` and `rename`. A file older than [`NETWORK_SALT_ROTATION`], or
/// dated ahead of the clock, is replaced and every memory record in the
/// directory is removed. A symlink, extra link, other owner, wrong mode or
/// wrong length refuses the memory; the caller still opens the session. Only
/// Unix and Windows store a protected salt; other platforms refuse it.
pub fn network_salt(dir: &Path, now: SystemTime) -> Result<[u8; 32], MemoryRefused> {
    #[cfg(windows)]
    {
        windows::network_salt(dir, now)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (dir, now);
        Err(MemoryRefused)
    }
    #[cfg(unix)]
    {
        let path = dir.join(NETWORK_SALT_NAME);
        match read_network_salt(&path, now) {
            Ok(salt) => Ok(salt),
            Err(SaltRead::Missing) => write_network_salt(&path, now),
            Err(SaltRead::Stale) => {
                wipe_memory_records(dir)?;
                write_network_salt(&path, now)
            }
            Err(SaltRead::Refused) => Err(MemoryRefused),
        }
    }
}

#[cfg(unix)]
fn unix_secs(now: SystemTime) -> Result<u64, SaltRead> {
    let secs = now
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| SaltRead::Refused)?
        .as_secs();
    if secs == 0 {
        return Err(SaltRead::Refused);
    }
    Ok(secs)
}

#[cfg(unix)]
fn read_stored_salt(path: &Path) -> Result<([u8; 32], u64), SaltRead> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(SaltRead::Missing)
        }
        Err(_) => return Err(SaltRead::Refused),
    };
    let meta = file.metadata().map_err(|_| SaltRead::Refused)?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let owner = unsafe { libc::geteuid() };
    if !meta.file_type().is_file()
        || meta.nlink() != 1
        || meta.uid() != owner
        || meta.permissions().mode() & 0o7777 != 0o600
        || meta.len() != NETWORK_SALT_LEN as u64
    {
        return Err(SaltRead::Refused);
    }
    let mut bytes = [0u8; NETWORK_SALT_LEN];
    file.take(NETWORK_SALT_LEN as u64)
        .read_exact(&mut bytes)
        .map_err(|_| SaltRead::Refused)?;
    let created = u64::from_be_bytes(bytes[..8].try_into().unwrap());
    if created == 0 {
        return Err(SaltRead::Refused);
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&bytes[8..]);
    Ok((salt, created))
}

/// The salt currently stored in `dir`, without creating or replacing it.
///
/// A caller that publishes memory compares this value with the salt it opened
/// on. [`network_salt`] is the wrong call for that comparison: a stale or
/// future-dated file would be rotated as a side effect of the read.
pub fn stored_network_salt(dir: &Path) -> Result<[u8; 32], MemoryRefused> {
    #[cfg(windows)]
    {
        windows::stored_network_salt(dir)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
        Err(MemoryRefused)
    }
    #[cfg(unix)]
    {
        read_stored_salt(&dir.join(NETWORK_SALT_NAME))
            .map(|(salt, _)| salt)
            .map_err(|_| MemoryRefused)
    }
}

#[cfg(unix)]
fn read_network_salt(path: &Path, now: SystemTime) -> Result<[u8; 32], SaltRead> {
    let (salt, created) = read_stored_salt(path)?;
    let now_secs = unix_secs(now)?;
    // A salt dated ahead of the clock was written by a clock that has since
    // been corrected. Rotating it fails toward less memory.
    if created > now_secs.saturating_add(60)
        || now_secs.saturating_sub(created) >= NETWORK_SALT_ROTATION.as_secs()
    {
        return Err(SaltRead::Stale);
    }
    Ok(salt)
}

#[cfg(unix)]
fn write_network_salt(path: &Path, now: SystemTime) -> Result<[u8; 32], MemoryRefused> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let created = unix_secs(now).map_err(|_| MemoryRefused)?;
    let salt: [u8; 32] = rand::random();
    let mut bytes = [0u8; NETWORK_SALT_LEN];
    bytes[..8].copy_from_slice(&created.to_be_bytes());
    bytes[8..].copy_from_slice(&salt);
    let temporary =
        path.with_file_name(format!(".network-salt.{:016x}.tmp", rand::random::<u64>()));
    let mut options = std::fs::OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    let written = options.open(&temporary).and_then(|mut file| {
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, path)
    });
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
        return Err(MemoryRefused);
    }
    Ok(salt)
}

/// Только имена, которые создают писатели памяти и соли.
#[cfg(any(unix, windows))]
fn is_memory_artifact(name: &std::ffi::OsStr) -> bool {
    if is_memory_file_name(name) {
        return true;
    }
    let Some(stem) = name
        .to_str()
        .and_then(|name| name.strip_prefix('.'))
        .and_then(|name| name.strip_suffix(".tmp"))
    else {
        return false;
    };
    let Some((owner, nonce)) = stem.rsplit_once('.') else {
        return false;
    };
    let hex = |part: &str, len| {
        part.len() == len
            && part
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    hex(nonce, 16) && (owner == NETWORK_SALT_NAME || hex(owner, 64))
}

#[cfg(any(unix, windows))]
fn wipe_memory_records(dir: &Path) -> Result<(), MemoryRefused> {
    let entries = std::fs::read_dir(dir).map_err(|_| MemoryRefused)?;
    for entry in entries {
        let entry = entry.map_err(|_| MemoryRefused)?;
        if is_memory_artifact(&entry.file_name()) {
            std::fs::remove_file(entry.path()).map_err(|_| MemoryRefused)?;
        }
    }
    Ok(())
}

/// Сброс после остановки клиента: новая соль, удаление памяти и временных записей.
/// Чужие имена и цели ссылок не затрагиваются. Ошибка удаления возвращается.
pub fn reset_memory(dir: &Path, now: SystemTime) -> Result<(), MemoryRefused> {
    #[cfg(windows)]
    {
        windows::reset_memory(dir, now)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (dir, now);
        Err(MemoryRefused)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::symlink_metadata(dir).map_err(|_| MemoryRefused)?;
        // SAFETY: geteuid не имеет предусловий.
        let owner = unsafe { libc::geteuid() };
        if !dir.is_absolute()
            || !meta.is_dir()
            || meta.uid() != owner
            || meta.permissions().mode() & 0o022 != 0
        {
            return Err(MemoryRefused);
        }
        write_network_salt(&dir.join(NETWORK_SALT_NAME), now)?;
        wipe_memory_records(dir)?;
        aegis_explain::emit(
            aegis_explain::Module::Memory,
            aegis_explain::Decision::Reset,
            aegis_explain::Reason::ExplicitReset,
            aegis_explain::Metrics::default(),
        );
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests;
