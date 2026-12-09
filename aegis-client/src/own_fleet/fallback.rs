//! Explicit user-carried recovery. Uses installed trust and the existing Store
//! lock; no enrollment, network fetch or legacy trust bootstrap is performed.
use aegis_core::own_fleet::Server;
use anyhow::{Context, Result};
use std::path::Path;

/// The selected server is released only after the combined manifest/checkpoint
/// record is durably published. Existing streams are never replayed.
pub fn import_envelope(directory: &Path, text: &[u8], now: u64) -> Result<Server> {
    let mut selected = None;
    super::mutate(directory, |state| {
        selected = Some(state.import_envelope(text, now)?);
        Ok(())
    })?;
    selected.context("fleet envelope did not select a server")
}
