//! Process-local exclusion complements the filesystem lock on every platform.
use anyhow::{Context, Result};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, Weak},
};

type Gates = BTreeMap<PathBuf, Weak<Mutex<()>>>;

pub(super) fn for_directory(directory: &Path) -> Result<Arc<Mutex<()>>> {
    static GATES: OnceLock<Mutex<Gates>> = OnceLock::new();
    // Aliases such as a trailing dot must not create independent gates.
    // The protected store still checks path custody before reading or writing.
    let path = directory
        .canonicalize()
        .context("fleet directory unavailable")?;
    let mut gates = GATES
        .get_or_init(Mutex::default)
        .lock()
        .map_err(|_| anyhow::anyhow!("fleet mutation registry unavailable"))?;
    gates.retain(|_, gate| gate.strong_count() != 0);
    if let Some(gate) = gates.get(&path).and_then(Weak::upgrade) {
        return Ok(gate);
    }
    let gate = Arc::new(Mutex::new(()));
    gates.insert(path, Arc::downgrade(&gate));
    Ok(gate)
}
