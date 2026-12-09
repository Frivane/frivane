//! Explicit custody and profile binding, provisioned by the local owner.
use super::{kx_floor::rejected, kx_floor_paths::FloorPaths};
use serde::Deserialize;
use std::{
    io,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalConfig {
    pub paths: FloorPaths,
    pub candidate_directory: PathBuf,
    pub device_ca: PathBuf,
    /// Digest of the four unchanged public bundle members.
    pub base_profile_sha256: String,
    /// Previously admitted digest, before this explicitly authorized successor.
    pub current_profile_sha256: String,
}

impl LocalConfig {
    pub fn load(path: &Path) -> io::Result<Self> {
        let bytes = crate::secret_file::read_config(path, 16 * 1024)?;
        let mut config: Self = serde_json::from_slice(&bytes).map_err(|_| rejected())?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        config.paths.resolve_paths(base);
        if config.candidate_directory.is_relative() {
            config.candidate_directory = base.join(&config.candidate_directory);
        }
        if config.device_ca.is_relative() {
            config.device_ca = base.join(&config.device_ca);
        }
        config.paths.validate()?;
        for digest in [&config.base_profile_sha256, &config.current_profile_sha256] {
            super::enrollment::protocol::digest(digest).map_err(|_| rejected())?;
        }
        Ok(config)
    }

    pub fn ca(&self) -> io::Result<Vec<u8>> {
        read_device_ca(&self.device_ca)
    }
}

/// The application owner may provision this private sidecar next to device
/// identity, outside the unchanged four-member public bundle.
pub fn optional_paths(identity: &Path) -> io::Result<Option<FloorPaths>> {
    let path = identity.join("kx-floor-paths.json");
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
        Ok(_) => (),
    }
    super::kx_floor::custody::parent(&path, false)?;
    let bytes = crate::secret_file::read_config(&path, 4096)?;
    let mut paths: FloorPaths = serde_json::from_slice(&bytes).map_err(|_| rejected())?;
    paths.resolve_paths(identity);
    paths.validate()?;
    Ok(Some(paths))
}

/// Enrollment and traffic use the same device pair. Installed runtime
/// settings take precedence; CLI and held owners use the private identity
/// sidecar. A present but invalid source is never treated as an unset pair.
pub fn device_paths(
    identity: &Path,
    configured: Option<&FloorPaths>,
) -> io::Result<Option<FloorPaths>> {
    match configured {
        Some(paths) => {
            paths.validate()?;
            Ok(Some(paths.clone()))
        }
        None => optional_paths(identity),
    }
}

/// Public CA follows the existing credential custody (root/service, 0644).
pub fn read_device_ca(path: &Path) -> io::Result<Vec<u8>> {
    super::credential(path, false).map(|bytes| bytes.to_vec())
}
