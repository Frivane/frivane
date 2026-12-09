//! Public signed bytes are read from owner-controlled service configuration.
//! No fleet private signing key is needed by a serving node.
use std::{io, path::Path};

pub fn document(path: &Path) -> io::Result<Vec<u8>> {
    aegis_core::secret_file::trusted_read_parent(path)?;
    let bytes = aegis_core::secret_file::read_config(
        path,
        aegis_core::own_fleet::MAX_DOCUMENT_BYTES as u64,
    )?;
    if bytes.is_empty() {
        return Err(io::Error::other("fleet document unavailable"));
    }
    Ok(bytes.to_vec())
}

#[cfg(test)]
#[path = "own_fleet_tests.rs"]
mod tests;
