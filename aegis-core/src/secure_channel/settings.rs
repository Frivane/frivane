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
    /// TCP payload silence. Legacy values through one hour also govern UDP.
    #[serde(default = "default_tcp_idle_ms")]
    pub idle_timeout_ms: u64,
    #[serde(default)]
    pub admission: AdmissionLimits,
}

fn default_handshake_timeout_ms() -> u64 {
    5_000
}

/// Leave five minutes of scheduling margin for a two-hour application timer.
pub const fn default_tcp_idle_ms() -> u64 {
    125 * 60 * 1000
}

pub const MAX_TCP_IDLE_MS: u64 = 86_400_000;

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

#[cfg(test)]
mod idle_tests {
    use super::super::{copy_with_idle_timeout, tests::fixture, Server};
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn idle_bounds_preserve_old_udp_settings() {
        let mut f = fixture();
        for ms in [1, 300_000, 3_600_000, default_tcp_idle_ms(), 86_400_000] {
            f.server.idle_timeout_ms = ms;
            let server = Server::load(&f.server).unwrap();
            assert_eq!(server.idle_timeout(), Duration::from_millis(ms));
            let udp = if ms > 3_600_000 { 300_000 } else { ms };
            assert_eq!(server.udp_idle_timeout(), Duration::from_millis(udp));
        }
        for ms in [0, 86_400_001] {
            f.server.idle_timeout_ms = ms;
            assert!(Server::load(&f.server).is_err());
        }
    }

    #[test]
    fn windows_tcp_idle_range() {
        let mut cfg = crate::tunnel_policy::WindowsTunnelSettings::default();
        assert_eq!(cfg.idle_timeout_secs, 7500);
        for seconds in [5, 60, 3600, 7500, 86400] {
            cfg.idle_timeout_secs = seconds;
            cfg.validate().unwrap();
        }
        for seconds in [4, 86401] {
            cfg.idle_timeout_secs = seconds;
            assert!(cfg.validate().is_err());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn two_hours_then_reverse_drain_and_reclaim() {
        let (mut client, mut a) = tokio::io::duplex(32);
        let (mut target, mut b) = tokio::io::duplex(32);
        let task = tokio::spawn(async move {
            copy_with_idle_timeout(&mut a, &mut b, Duration::from_millis(default_tcp_idle_ms()))
                .await
        });
        client.write_u8(1).await.unwrap();
        assert_eq!(target.read_u8().await.unwrap(), 1);
        tokio::time::advance(Duration::from_secs(7200)).await;
        client.write_u8(2).await.unwrap();
        assert_eq!(target.read_u8().await.unwrap(), 2);
        client.shutdown().await.unwrap();
        assert_eq!(target.read(&mut [0]).await.unwrap(), 0);
        tokio::time::advance(Duration::from_secs(299)).await;
        target.write_u8(3).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 3);
        let start = tokio::time::Instant::now();
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
        assert_eq!(start.elapsed(), Duration::from_secs(300));
    }
}
