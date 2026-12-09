//! Explicit local custody, independent of public bundle and invitation formats.
use serde::{Deserialize, Serialize};
use std::{
    io,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FloorPaths {
    pub document: PathBuf,
    pub state: PathBuf,
}

impl FloorPaths {
    pub fn resolve_paths(&mut self, base: &Path) {
        for path in [&mut self.document, &mut self.state] {
            if path.is_relative() {
                *path = base.join(&*path);
            }
        }
    }

    pub fn validate(&self) -> io::Result<()> {
        if self.document.as_os_str().is_empty()
            || self.state.as_os_str().is_empty()
            || self.document == self.state
            || self.document == self.lock_path()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid floor custody paths",
            ));
        }
        Ok(())
    }

    pub(crate) fn lock_path(&self) -> PathBuf {
        let mut name = self.state.as_os_str().to_os_string();
        name.push(".lock");
        name.into()
    }
}
