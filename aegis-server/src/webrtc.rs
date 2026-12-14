//! Owned WebRTC intermediary and separate verified-TLS signaling broker.
use aegis_core::carrier_runtime::PrivacySettings;
use aegis_webrtc::{runtime_settings::RuntimeSettings, AdmissionKey};
use serde::Deserialize;
#[cfg(feature = "sfu-media-vp8")]
use std::net::IpAddr;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};
mod runtime;
pub use runtime::run;

#[derive(Clone, Debug, clap::Args)]
pub struct Args {
    #[arg(long)]
    pub config: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    relay_config: PathBuf,
    signaling_listen: SocketAddr,
    client_key_file: PathBuf,
    intermediary_key_file: PathBuf,
    runtime: RuntimeSettings,
    privacy: Option<PrivacySettings>,
    max_sessions: usize,
    #[cfg(feature = "sfu-media-vp8")]
    sfu: Option<SfuRunSettings>,
}

#[cfg(feature = "sfu-media-vp8")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SfuRunSettings {
    bootstrap: crate::sfu_bootstrap::SfuBootstrapSettings,
    allowed_sfu_ips: Vec<IpAddr>,
}
fn private_read(path: &Path, max: usize) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    aegis_core::secret_file::trusted_read_parent(path)?;
    aegis_core::secret_file::read(path, max as u64)
}
fn admission(path: &Path) -> anyhow::Result<AdmissionKey> {
    let raw = private_read(path, 65)?;
    let text =
        std::str::from_utf8(&raw).map_err(|_| anyhow::anyhow!("signaling credential rejected"))?;
    Ok(AdmissionKey::from_hex(
        text.strip_suffix('\n').unwrap_or(text),
    )?)
}
