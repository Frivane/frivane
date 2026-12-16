//! Windows carrier state uses the same protected-handle policy as credentials.
use super::*;
use aegis_core::{brain::carrier_failover::CarrierFailover, secret_file, windows_file};
use std::{io, time::Instant};

/// Never adopt or repair an existing directory's ACLs implicitly.
pub fn private_directory(path: &Path) -> bool {
    fn prepare(path: &Path) -> io::Result<()> {
        if !path.is_absolute() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        windows_file::reject_reparse_ancestry(path)?;
        if !path.try_exists()? {
            windows_file::trusted_directory(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
            windows_file::create_private_directory(path, false, false)?;
        }
        windows_file::trusted_directory(path)
    }
    prepare(path).is_ok()
}

fn directory(dir: &Path) -> Result<(), MemoryRefused> {
    if !dir.is_absolute() {
        return Err(MemoryRefused);
    }
    windows_file::trusted_directory(dir).map_err(|_| MemoryRefused)
}

pub(super) fn load_memory_inner(
    dir: &Path,
    identity: &[u8; 32],
    controller: &mut CarrierFailover,
    now: Instant,
) -> Result<bool, MemoryRefused> {
    directory(dir)?;
    let path = memory_file(dir, identity);
    let bytes = match secret_file::read(
        &path,
        aegis_core::brain::carrier_failover::MAX_MEMORY_BYTES as u64,
    ) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(MemoryRefused),
    };
    controller
        .import_memory(&bytes, now)
        .map_err(|_| MemoryRefused)?;
    if controller.remembered_networks() == 0 {
        std::fs::remove_file(path).map_err(|_| MemoryRefused)?;
    } else {
        store_memory(dir, identity, controller, now)?;
    }
    Ok(true)
}

pub fn store_memory(
    dir: &Path,
    identity: &[u8; 32],
    controller: &CarrierFailover,
    now: Instant,
) -> Result<(), MemoryRefused> {
    directory(dir)?;
    let bytes = controller.export_memory(now).map_err(|_| MemoryRefused)?;
    let path = memory_file(dir, identity);
    trim_memory_files(dir, &path);
    windows_file::atomic_write_private(&path, &bytes, true, false).map_err(|_| MemoryRefused)?;
    aegis_explain::emit(
        aegis_explain::Module::Memory,
        aegis_explain::Decision::Saved,
        aegis_explain::Reason::StateChanged,
        aegis_explain::Metrics {
            count: controller.remembered_networks(),
            ..Default::default()
        },
    );
    Ok(())
}

fn read_salt(dir: &Path) -> io::Result<([u8; 32], u64)> {
    let bytes = secret_file::read(&dir.join(NETWORK_SALT_NAME), 40)?;
    if bytes.len() != 40 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let created = u64::from_be_bytes(bytes[..8].try_into().unwrap());
    if created == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((bytes[8..].try_into().unwrap(), created))
}

fn seconds(now: SystemTime) -> Result<u64, MemoryRefused> {
    now.duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| MemoryRefused)
        .and_then(|duration| {
            (duration.as_secs() > 0)
                .then_some(duration.as_secs())
                .ok_or(MemoryRefused)
        })
}

fn write_salt(dir: &Path, now: SystemTime, replace: bool) -> Result<[u8; 32], MemoryRefused> {
    let salt: [u8; 32] = rand::random();
    let mut bytes = [0; 40];
    bytes[..8].copy_from_slice(&seconds(now)?.to_be_bytes());
    bytes[8..].copy_from_slice(&salt);
    windows_file::atomic_write_private(&dir.join(NETWORK_SALT_NAME), &bytes, replace, false)
        .map_err(|_| MemoryRefused)?;
    Ok(salt)
}

pub(super) fn network_salt(dir: &Path, now: SystemTime) -> Result<[u8; 32], MemoryRefused> {
    directory(dir)?;
    match read_salt(dir) {
        Ok((salt, created)) => {
            let current = seconds(now)?;
            if created <= current.saturating_add(60)
                && current.saturating_sub(created) < NETWORK_SALT_ROTATION.as_secs()
            {
                return Ok(salt);
            }
            wipe(dir)?;
            write_salt(dir, now, true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => write_salt(dir, now, false),
        Err(_) => Err(MemoryRefused),
    }
}

pub(super) fn stored_network_salt(dir: &Path) -> Result<[u8; 32], MemoryRefused> {
    directory(dir)?;
    read_salt(dir)
        .map(|(salt, _)| salt)
        .map_err(|_| MemoryRefused)
}

pub(super) fn reset_memory(dir: &Path, now: SystemTime) -> Result<(), MemoryRefused> {
    directory(dir)?;
    write_salt(dir, now, true)?;
    wipe(dir)?;
    aegis_explain::emit(
        aegis_explain::Module::Memory,
        aegis_explain::Decision::Reset,
        aegis_explain::Reason::ExplicitReset,
        Default::default(),
    );
    Ok(())
}

fn wipe(dir: &Path) -> Result<(), MemoryRefused> {
    wipe_memory_records(dir)?;
    for entry in std::fs::read_dir(dir).map_err(|_| MemoryRefused)? {
        let entry = entry.map_err(|_| MemoryRefused)?;
        let name = entry.file_name();
        let temporary = name
            .to_str()
            .and_then(|name| name.strip_prefix(".aegis-"))
            .and_then(|name| name.strip_suffix(".tmp"))
            .is_some_and(|nonce| {
                nonce.len() == 32
                    && nonce
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            });
        if temporary {
            std::fs::remove_file(entry.path()).map_err(|_| MemoryRefused)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
