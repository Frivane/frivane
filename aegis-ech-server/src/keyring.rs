use crate::native::{success, Hpke, Keys};
use anyhow::{ensure, Context, Result};
use aws_lc_sys as ssl;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_OVERLAP: u64 = 7 * 24 * 3600;

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct StoredKey {
    id: u8,
    private: Vec<u8>,
    not_after: u64,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Ring {
    version: u8,
    public_name: String,
    current: StoredKey,
    previous: Option<StoredKey>,
}

pub(crate) fn now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

fn name(value: &str) -> Result<CString> {
    ensure!(
        value.parse::<std::net::IpAddr>().is_err(),
        "ECH public_name must be a DNS name"
    );
    ensure!(
        value.len() <= 253 && value.contains('.') && !value.ends_with('.'),
        "invalid ECH public_name"
    );
    ensure!(
        value.split('.').all(|label| !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')),
        "invalid ECH public_name"
    );
    ensure!(
        value == value.to_ascii_lowercase(),
        "ECH public_name must be lowercase"
    );
    let last = value.rsplit('.').next().unwrap_or_default();
    ensure!(
        !last.bytes().all(|c| c.is_ascii_digit())
            && !last
                .strip_prefix("0x")
                .is_some_and(|suffix| suffix.bytes().all(|c| c.is_ascii_hexdigit())),
        "ECH public_name must not end in a numeric component"
    );
    Ok(CString::new(value)?)
}

fn generate(id: u8) -> Result<StoredKey> {
    // SAFETY: the owner guards the initialized HPKE key and the output has its declared capacity.
    unsafe {
        let key = Hpke::new(ssl::EVP_HPKE_KEY_new())?;
        success(ssl::EVP_HPKE_KEY_generate(
            key.ptr(),
            ssl::EVP_hpke_x25519_hkdf_sha256(),
        ))?;
        let mut private = Zeroizing::new(vec![0u8; 32]);
        let mut length = 0;
        success(ssl::EVP_HPKE_KEY_private_key(
            key.ptr(),
            private.as_mut_ptr(),
            &mut length,
            private.len(),
        ))?;
        ensure!(length == 32, "unexpected HPKE private key size");
        Ok(StoredKey {
            id,
            private: private.to_vec(),
            not_after: 0,
        })
    }
}

fn config(key: &StoredKey, public_name: &str) -> Result<(Hpke, Vec<u8>)> {
    let public_name = name(public_name)?;
    ensure!(key.private.len() == 32, "invalid ECH private key size");
    // SAFETY: bounded key input, valid C name, native output freed after copying public bytes.
    unsafe {
        let hpke = Hpke::new(ssl::EVP_HPKE_KEY_new())?;
        success(ssl::EVP_HPKE_KEY_init(
            hpke.ptr(),
            ssl::EVP_hpke_x25519_hkdf_sha256(),
            key.private.as_ptr(),
            key.private.len(),
        ))?;
        let mut out = std::ptr::null_mut();
        let mut length = 0;
        success(ssl::SSL_marshal_ech_config(
            &mut out,
            &mut length,
            key.id,
            hpke.ptr(),
            public_name.as_ptr(),
            64,
        ))?;
        let bytes = std::slice::from_raw_parts(out, length).to_vec();
        ssl::OPENSSL_free(out.cast());
        Ok((hpke, bytes))
    }
}

fn read(path: &Path) -> Result<Ring> {
    aegis_core::secret_file::trusted_read_parent(path).context("ECH key directory rejected")?;
    let bytes = aegis_core::secret_file::read(path, 16 * 1024).context("ECH key file rejected")?;
    decode(&bytes)
}

fn decode(bytes: &[u8]) -> Result<Ring> {
    // Do not surface serde errors: malformed input can contain key material.
    let ring: Ring =
        serde_json::from_slice(bytes).map_err(|_| anyhow::anyhow!("invalid ECH key file"))?;
    ensure!(
        ring.version == 1 && ring.current.not_after == 0,
        "invalid ECH key version or lifetime"
    );
    name(&ring.public_name)?;
    if let Some(old) = &ring.previous {
        ensure!(
            old.id != ring.current.id && old.not_after > 0,
            "invalid ECH overlap"
        );
    }
    Ok(ring)
}

fn list(ring: &Ring) -> Result<Vec<u8>> {
    let (_, config) = config(&ring.current, &ring.public_name)?;
    let mut list = u16::try_from(config.len())?.to_be_bytes().to_vec();
    list.extend_from_slice(&config);
    Ok(list)
}

/// Create a new 0600 key file without replacing an existing generation. Returns public bytes only.
pub fn issue(path: &Path, public_name: &str) -> Result<String> {
    name(public_name)?;
    let mut output = crate::publication::Prepared::prepare(path, crate::publication::Mode::Create)?;
    output.acquire()?;
    let ring = Ring {
        version: 1,
        public_name: public_name.into(),
        current: generate(rand::random())?,
        previous: None,
    };
    let public = base64::engine::general_purpose::STANDARD.encode(list(&ring)?);
    let bytes = Zeroizing::new(serde_json::to_vec(&ring)?);
    output.publish(&bytes).context("create ECH key file")?;
    Ok(public)
}

/// Export the current ECHConfigList for an explicit device-profile pin. No private bytes escape.
pub fn public_config(path: &Path) -> Result<String> {
    Ok(base64::engine::general_purpose::STANDARD.encode(list(&read(path)?)?))
}

/// Atomically replace the current generation, retaining its predecessor for a bounded overlap.
/// A second rotation during overlap refuses, preventing premature removal of a still-valid key.
pub fn rotate(path: &Path, overlap_secs: u64) -> Result<String> {
    ensure!(
        (1..=MAX_OVERLAP).contains(&overlap_secs),
        "ECH overlap must be 1..604800 seconds"
    );
    let mut output =
        crate::publication::Prepared::prepare(path, crate::publication::Mode::Replace)?;
    output.acquire()?;
    let mut ring = decode(&output.read()?)?;
    let time = now()?;
    ensure!(
        ring.previous
            .as_ref()
            .is_none_or(|key| key.not_after <= time),
        "ECH overlap is still active"
    );
    let mut id = rand::random();
    while id == ring.current.id || ring.previous.as_ref().is_some_and(|key| key.id == id) {
        id = rand::random();
    }
    let next = generate(id)?;
    let mut previous = std::mem::replace(&mut ring.current, next);
    previous.not_after = time
        .checked_add(overlap_secs)
        .context("ECH lifetime overflow")?;
    ring.previous = Some(previous);
    let public = base64::engine::general_purpose::STANDARD.encode(list(&ring)?);
    let bytes = Zeroizing::new(serde_json::to_vec(&ring)?);
    output.publish(&bytes).context("rotate ECH key file")?;
    Ok(public)
}

pub(crate) fn load(path: &Path, public_name: &str) -> Result<(Keys, [u8; 32], u64)> {
    use sha2::{Digest, Sha256};
    let ring = read(path)?;
    ensure!(
        ring.public_name == public_name,
        "ECH key public_name mismatch"
    );
    let time = now()?;
    let active = ring.previous.as_ref().filter(|key| key.not_after > time);
    let expires = active.map_or(u64::MAX, |key| key.not_after);
    let mut digest = Sha256::new();
    // SAFETY: native keys are copied by SSL_ECH_KEYS_add; temporary owners remain live during each call.
    unsafe {
        let keys = Keys::new(ssl::SSL_ECH_KEYS_new())?;
        for (key, retry) in std::iter::once((&ring.current, 1)).chain(active.map(|key| (key, 0))) {
            let (hpke, config) = config(key, public_name)?;
            digest.update(&config);
            success(ssl::SSL_ECH_KEYS_add(
                keys.ptr(),
                retry,
                config.as_ptr(),
                config.len(),
                hpke.ptr(),
            ))?;
        }
        Ok((keys, digest.finalize().into(), expires))
    }
}
