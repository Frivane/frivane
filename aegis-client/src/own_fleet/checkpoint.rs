//! Retain the latest accepted generation independently of the manifest file.
//! Publish first: an interrupted second publication fails closed on restart.
use super::{publish_record, Binding, ProtectedIdentityStore, State};
use aegis_core::own_fleet::Checkpoint;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

pub(super) const FILE: &str = "own-fleet-checkpoint.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Retained {
    binding: Binding,
    checkpoint: Checkpoint,
}

pub(super) fn read(
    store: &ProtectedIdentityStore,
    directory: &Path,
    binding: &Binding,
) -> Result<Option<Checkpoint>> {
    match fs::symlink_metadata(directory.join(FILE)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    let retained: Retained = serde_json::from_slice(&store.read(FILE)?)
        .map_err(|_| anyhow::anyhow!("fleet retained checkpoint rejected"))?;
    ensure!(
        retained.binding == *binding,
        "fleet checkpoint binding changed"
    );
    Ok(Some(retained.checkpoint))
}

pub(super) fn persist(directory: &Path, state: &State) -> Result<()> {
    let retained = Retained {
        binding: state.binding.clone(),
        checkpoint: state.checkpoint.clone(),
    };
    let replace = fs::symlink_metadata(directory.join(FILE)).is_ok();
    publish_record(directory, FILE, &serde_json::to_vec(&retained)?, replace)
}
