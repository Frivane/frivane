//! File-backed identities and their explicit local paths.
use super::AdmissionLimits;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kx_floor: Option<super::kx_floor_paths::FloorPaths>,
    pub server_name: String,
    pub server_ca: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSettings {
    #[serde(default)]
    pub kx_floor: Option<super::kx_floor_paths::FloorPaths>,
    pub cert: PathBuf,
    pub key: PathBuf,
    pub client_ca: PathBuf,
    /// SHA-256 of each permitted device's DER leaf certificate. No shared secret.
    #[serde(default)]
    pub allowed_client_sha256: Vec<String>,
    /// Operator-managed device lifecycle; mutually exclusive with static pins.
    #[serde(default)]
    pub device_registry: Option<PathBuf>,
    #[serde(default = "default_handshake_timeout_ms")]
    pub handshake_timeout_ms: u64,
    #[serde(default = "default_idle_timeout_ms")]
    pub idle_timeout_ms: u64,
    #[serde(default)]
    pub admission: AdmissionLimits,
}

fn default_handshake_timeout_ms() -> u64 {
    5_000
}

fn default_idle_timeout_ms() -> u64 {
    300_000
}

impl ClientSettings {
    pub fn resolve_paths(&mut self, base: &Path) {
        if let Some(paths) = &mut self.kx_floor {
            paths.resolve_paths(base);
        }
        for path in [&mut self.server_ca, &mut self.cert, &mut self.key] {
            if path.is_relative() {
                *path = base.join(&*path);
            }
        }
    }
}

impl ServerSettings {
    pub fn resolve_paths(&mut self, base: &Path) {
        if let Some(paths) = &mut self.kx_floor {
            paths.resolve_paths(base);
        }
        for path in [&mut self.client_ca, &mut self.cert, &mut self.key] {
            if path.is_relative() {
                *path = base.join(&*path);
            }
        }
        if let Some(path) = &mut self.device_registry {
            if path.is_relative() {
                *path = base.join(&*path);
            }
        }
    }
}
