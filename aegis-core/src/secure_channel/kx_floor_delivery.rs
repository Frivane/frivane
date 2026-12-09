//! Opt-in signed floor delivery inside established authenticated channels.
//! Existing bundles, invitations and PolicyAck replies retain their bytes.
use super::{
    ca_transition::ProfileTransition,
    kx_floor::{self, custody, rejected, KxFloor},
    kx_floor_paths::FloorPaths,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io,
    path::{Path, PathBuf},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_DELIVERY_BYTES: usize = 12 * 1024;
const DOMAIN: &[u8] = b"AEGIS-INNER-KX-FLOOR-PROFILE-V1\0";

/// The successor binds an unchanged public bundle digest and the complete
/// canonical floor envelope. Only a CA-signed ProfileTransition admits it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delivery {
    pub schema: String,
    pub base_profile_sha256: String,
    pub floor: KxFloor,
    pub transition: ProfileTransition,
}

pub fn profile_digest(base_profile_sha256: &str, floor: &KxFloor) -> io::Result<String> {
    let base = super::enrollment::protocol::digest(base_profile_sha256).map_err(|_| rejected())?;
    let bytes = serde_json::to_vec(floor).map_err(|_| rejected())?;
    KxFloor::parse(&bytes)?;
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update(base);
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
    Ok(hex::encode(hash.finalize()))
}

impl Delivery {
    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_DELIVERY_BYTES {
            return Err(rejected());
        }
        let delivery: Self = serde_json::from_slice(bytes).map_err(|_| rejected())?;
        if delivery.schema != "aegis_inner_kx_floor_delivery_v1" {
            return Err(rejected());
        }
        Ok(delivery)
    }

    pub fn verify(&self, ca: &[u8], base: &str, current: &str, now: u64) -> io::Result<String> {
        if self.schema != "aegis_inner_kx_floor_delivery_v1" || self.base_profile_sha256 != base
            || self.transition.predecessor_profile_sha256 != current
            // A floor-only delivery cannot authorize a different browser ID.
            || self.transition.successor_browser_profile_id.is_some()
        {
            return Err(rejected());
        }
        self.transition.verify(ca, now)?;
        self.floor.verify_pending(ca, now)?;
        let successor = profile_digest(base, &self.floor)?;
        if self.transition.successor_profile_sha256 != successor {
            return Err(rejected());
        }
        Ok(successor)
    }

    /// Stage a candidate beside a successor profile. This does not change the
    /// current floor or its high-water mark. The existing receipt transition
    /// must admit the successor before the owner selects this document path.
    pub fn stage(
        &self,
        paths: &FloorPaths,
        candidate: &Path,
        ca: &[u8],
        base: &str,
        current: &str,
        now: u64,
    ) -> io::Result<String> {
        let successor = self.verify(ca, base, current, now)?;
        let bytes = serde_json::to_vec(&self.floor).map_err(|_| rejected())?;
        let delivery = serde_json::to_vec(self).map_err(|_| rejected())?;
        if delivery.len() > MAX_DELIVERY_BYTES {
            return Err(rejected());
        }
        kx_floor::store::validate_staged(paths, &bytes, ca, now)?;
        let document = candidate.join("inner-kx-floor.json");
        let destination = custody::parent(&document, true)?;
        let active = custody::parent(&paths.document, false)?;
        if destination == active {
            return Err(rejected());
        }
        stage_file(&document, &bytes, kx_floor::MAX_DOCUMENT_BYTES)?;
        let transition = candidate.join("profile-transition.json");
        stage_file(
            &transition,
            &serde_json::to_vec(&self.transition).map_err(|_| rejected())?,
            MAX_DELIVERY_BYTES,
        )?;
        stage_file(&delivery_path(&document), &delivery, MAX_DELIVERY_BYTES)?;
        Ok(successor)
    }
}

fn stage_file(path: &Path, bytes: &[u8], bound: usize) -> io::Result<()> {
    match custody::read_bounded(path, bound) {
        Ok(_) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    custody::atomic_private(path, bytes)
}

pub fn delivery_path(document: &Path) -> PathBuf {
    let mut name = document.as_os_str().to_os_string();
    name.push(".delivery");
    name.into()
}

/// Sender reads only the configured local artifact. No peer supplies a path.
pub fn read_stored(paths: &FloorPaths, ca: &[u8], now: u64) -> io::Result<Vec<u8>> {
    let bytes = custody::read_bounded(&delivery_path(&paths.document), MAX_DELIVERY_BYTES)?;
    let delivery = Delivery::parse(&bytes)?;
    delivery.verify(
        ca,
        &delivery.base_profile_sha256,
        &delivery.transition.predecessor_profile_sha256,
        now,
    )?;
    let document = custody::read_document(&paths.document)?;
    if KxFloor::parse(&document)? != delivery.floor {
        return Err(rejected());
    }
    Ok(bytes)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    nonce: String,
    delivery: Delivery,
}

/// Caller has already authenticated TLS and checked the current registry lease.
/// The nonce binds this bounded response to the requested control operation.
pub async fn write_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    nonce: &str,
    bytes: &[u8],
) -> io::Result<()> {
    super::enrollment::protocol::digest(nonce).map_err(|_| rejected())?;
    let response = Response {
        nonce: nonce.to_owned(),
        delivery: Delivery::parse(bytes)?,
    };
    let bytes = serde_json::to_vec(&response).map_err(|_| rejected())?;
    if bytes.len() > MAX_DELIVERY_BYTES + 128 {
        return Err(rejected());
    }
    stream.write_u32(bytes.len() as u32).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await
}

pub async fn read_response<S: AsyncRead + Unpin>(
    stream: &mut S,
    nonce: &str,
) -> io::Result<Delivery> {
    let size = stream.read_u32().await? as usize;
    if size == 0 || size > MAX_DELIVERY_BYTES + 128 {
        return Err(rejected());
    }
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes).await?;
    let response: Response = serde_json::from_slice(&bytes).map_err(|_| rejected())?;
    if response.nonce != nonce {
        return Err(rejected());
    }
    Delivery::parse(&serde_json::to_vec(&response.delivery).map_err(|_| rejected())?)
}
