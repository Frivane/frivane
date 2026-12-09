//! Publish a complete private generation without exposing a partial final file.
use anyhow::{ensure, Context, Result};
use std::path::Path;

const TEMP_PREFIX: &str = ".ech-tmp-";

pub(crate) fn validate_path(path: &Path) -> Result<()> {
    let filename = path.file_name().context("ECH output needs a file name")?;
    let filename = filename.as_encoded_bytes();
    // Unicode-normalizing filesystems can alias non-ASCII names to the ASCII
    // service names (for example, Kelvin sign to K). Keep leaf names ASCII;
    // parent directory names are unrestricted by this lexical check.
    ensure!(
        filename.is_ascii() && !filename.contains(&0),
        "ECH output file name must use ASCII"
    );
    ensure!(
        path.as_os_str().as_encoded_bytes().ends_with(filename),
        "ECH output needs a file name without trailing separators or dot components"
    );
    // Reserve both namespaces even on case-insensitive filesystems. In
    // particular, `.ech-lock` is a dotfile with no Path::extension().
    ensure!(
        !filename.eq_ignore_ascii_case(b".ech-lock")
            && !path
                .extension()
                .is_some_and(|ext| ext.as_encoded_bytes().eq_ignore_ascii_case(b"ech-lock"))
            && !filename
                .get(..TEMP_PREFIX.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(TEMP_PREFIX.as_bytes())),
        "reserved ECH output name"
    );
    Ok(())
}

#[cfg(unix)]
pub(crate) use crate::key_mutation::{Mode, Prepared};

#[cfg(not(unix))]
pub(crate) enum Mode {
    Create,
    Replace,
}

#[cfg(not(unix))]
pub(crate) struct Prepared;

#[cfg(not(unix))]
impl Prepared {
    pub(crate) fn prepare(path: &Path, _mode: Mode) -> Result<Self> {
        validate_path(path)?;
        anyhow::bail!("server ECH key mutations require Unix permission enforcement")
    }

    pub(crate) fn acquire(&mut self) -> Result<()> {
        anyhow::bail!("server ECH key mutations require Unix permission enforcement")
    }

    pub(crate) fn read(&self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        anyhow::bail!("server ECH key mutations require Unix permission enforcement")
    }

    pub(crate) fn publish(self, _bytes: &[u8]) -> Result<()> {
        anyhow::bail!("server ECH key mutations require Unix permission enforcement")
    }
}
