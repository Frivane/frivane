use super::{Binding, State};
use crate::protected_identity_store::ProtectedIdentityStore;
use anyhow::{ensure, Context, Result};
use std::{fs, io::Write, path::Path};

pub const FILE: &str = "own-fleet.json";
const BINDING_FILE: &str = "own-fleet-trust.json";
const MAX_STATE: usize = 256 * 1024;

#[path = "checkpoint.rs"]
mod checkpoint;
#[path = "mutation_lock.rs"]
mod mutation_lock;

fn decode(store: &ProtectedIdentityStore, directory: &Path) -> Result<State> {
    let mut state: State = serde_json::from_slice(&store.read_online(FILE)?)
        .map_err(|_| anyhow::anyhow!("fleet state rejected"))?;
    let binding: Binding = serde_json::from_slice(&store.read(BINDING_FILE)?)
        .map_err(|_| anyhow::anyhow!("fleet trust binding rejected"))?;
    ensure!(state.binding == binding, "fleet trust binding changed");
    if let Some(retained) = checkpoint::read(store, directory, &binding)? {
        ensure!(
            state.checkpoint.fleet_id == retained.fleet_id
                && state.checkpoint.revision == retained.revision
                && state.checkpoint.manifest_sha256 == retained.manifest_sha256
                && state.checkpoint.last_seen_unix_secs <= retained.last_seen_unix_secs,
            "fleet publication incomplete"
        );
        // A failed preference write may advance only the clock. Keep the
        // accepted generation usable without forgetting the retained time.
        state.checkpoint = retained;
    }
    Ok(state)
}

pub fn read(directory: &Path) -> Result<Option<State>> {
    match fs::symlink_metadata(directory.join(FILE)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match fs::symlink_metadata(directory.join(BINDING_FILE)) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    ensure!(
                        !directory.join(checkpoint::FILE).try_exists()?,
                        "fleet trust binding missing"
                    );
                    return Ok(None);
                }
                _ => anyhow::bail!("installed fleet manifest missing"),
            }
        }
        Err(_) => anyhow::bail!("fleet state unavailable"),
        Ok(_) => {}
    }
    let store = ProtectedIdentityStore::open_existing(directory)?;
    let state = decode(&store, directory)?;
    validate_binding(directory, &state.binding)?;
    Ok(Some(state))
}

pub fn install(directory: &Path, binding: Binding, bytes: &[u8], now: u64) -> Result<()> {
    let gate = mutation_lock::for_directory(directory)?;
    let _guard = gate
        .lock()
        .map_err(|_| anyhow::anyhow!("fleet mutation lock unavailable"))?;
    let store = ProtectedIdentityStore::open_existing(directory)?;
    validate_binding(directory, &binding)?;
    ensure!(
        !directory.join(FILE).try_exists()?,
        "fleet is already installed"
    );
    let existing = directory.join(BINDING_FILE).try_exists()?;
    let previous = if existing {
        let installed: Binding = serde_json::from_slice(&store.read(BINDING_FILE)?)
            .map_err(|_| anyhow::anyhow!("fleet trust binding rejected"))?;
        ensure!(installed == binding, "fleet trust binding changed");
        Some(
            checkpoint::read(&store, directory, &binding)?
                .context("fleet recovery checkpoint missing")?,
        )
    } else {
        ensure!(
            !directory.join(checkpoint::FILE).try_exists()?,
            "fleet trust binding missing"
        );
        None
    };
    let state = State::install_with_checkpoint(binding, bytes, now, previous.as_ref())?;
    if !existing {
        aegis_core::secret_file::write_private_new(
            &directory.join(BINDING_FILE),
            &serde_json::to_vec(&state.binding)?,
        )?;
    }
    store.revalidate()?;
    checkpoint::persist(directory, &state)?;
    publish(directory, &serde_json::to_vec(&state)?, false)
}

pub fn mutate(directory: &Path, change: impl FnOnce(&mut State) -> Result<()>) -> Result<()> {
    mutate_inner(directory, false, |state| {
        change(state)?;
        Ok(true)
    })
}

pub(super) fn mutate_if_installed(
    directory: &Path,
    change: impl FnOnce(&mut State) -> Result<bool>,
) -> Result<()> {
    mutate_inner(directory, true, change)
}

fn mutate_inner(
    directory: &Path,
    optional: bool,
    change: impl FnOnce(&mut State) -> Result<bool>,
) -> Result<()> {
    let gate = mutation_lock::for_directory(directory)?;
    let _guard = gate
        .lock()
        .map_err(|_| anyhow::anyhow!("fleet mutation lock unavailable"))?;
    if optional && !directory.join(FILE).try_exists()? {
        // Only a genuinely legacy identity may skip persistence. A missing
        // installed manifest/checkpoint must still fail closed.
        ensure!(read(directory)?.is_none(), "fleet state changed");
        return Ok(());
    }
    let store = ProtectedIdentityStore::open_existing(directory)?;
    let mut state = decode(&store, directory)?;
    validate_binding(directory, &state.binding)?;
    let changed = change(&mut state)?;
    store.revalidate()?;
    if !changed {
        return Ok(());
    }
    checkpoint::persist(directory, &state)?;
    publish(directory, &serde_json::to_vec(&state)?, true)
}

fn validate_binding(directory: &Path, binding: &Binding) -> Result<()> {
    let pin = crate::public_profile_file::read_public(&directory.join("bundle-profile.sha256"))?;
    ensure!(
        pin == binding.profile_sha256.as_bytes(),
        "fleet profile binding rejected"
    );
    let ca = crate::protected_identity_file::read_private(&directory.join("device-ca.pem"))?;
    ensure!(
        super::ca_digest(&ca)? == binding.device_ca_sha256,
        "fleet device CA rejected"
    );
    Ok(())
}

fn publish(directory: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    publish_record(directory, FILE, bytes, replace)
}

fn publish_record(directory: &Path, name: &str, bytes: &[u8], replace: bool) -> Result<()> {
    ensure!(bytes.len() <= MAX_STATE, "fleet state exceeds bound");
    let path = directory.join(name);
    aegis_core::secret_file::trusted_parent(&path)?;
    if replace {
        // Unlike identity inputs, this combined record may contain a 64 KiB
        // JSON string escaped inside another envelope, hence the 256 KiB cap.
        let metadata = fs::symlink_metadata(&path)?;
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.is_file() && metadata.nlink() == 1 && metadata.mode() & 0o077 == 0,
            "fleet state custody rejected"
        );
        // The protected store and ancestry checks established operator ownership.
        ensure!(
            metadata.uid() == fs::metadata(directory)?.uid(),
            "fleet state owner rejected"
        );
    }
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    temporary.write_all(bytes)?;
    temporary.as_file().sync_all()?;
    if replace {
        temporary.persist(&path).map_err(|error| error.error)?;
    } else {
        temporary
            .persist_noclobber(&path)
            .map_err(|error| error.error)?;
    }
    aegis_core::secret_file::sync_directory(directory).context("fleet publication sync failed")
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
