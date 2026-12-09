//! Bounded untrusted message/file input, independent of protected identity I/O.
use aegis_core::own_fleet::envelope::MAX_ENVELOPE_BYTES;
use anyhow::{ensure, Result};
use std::{fs::OpenOptions, io::Read, os::unix::fs::OpenOptionsExt, path::Path};

pub(super) fn read(input: Option<&Path>, stdin: impl Read) -> Result<Vec<u8>> {
    match input {
        None => bounded(stdin),
        Some(path) if path == Path::new("-") => bounded(stdin),
        Some(path) => {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)?;
            let metadata = file.metadata()?;
            ensure!(
                metadata.is_file() && metadata.len() <= MAX_ENVELOPE_BYTES as u64,
                "fleet envelope must be a bounded regular file"
            );
            bounded(file)
        }
    }
}

fn bounded(input: impl Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input
        .take(MAX_ENVELOPE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_ENVELOPE_BYTES,
        "fleet envelope exceeds size limit"
    );
    Ok(bytes)
}

#[cfg(test)]
#[path = "envelope_input_tests.rs"]
mod tests;
