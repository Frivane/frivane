//! Non-exportable device key. Android installs an Android Keystore signer.
//! Host tests install a process-local P-256 signer for the same calls.
//! A PEM file key never goes through this module.

use crate::device_signer::DeviceSigner;
use aegis_core::secure_channel;
use rustls::pki_types::alg_id;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

pub const MARKER: &str = "keystore.alias";
pub const ALIAS_FILE: &[u8] = b"aegis.device\n";
pub const POSSESSION: &[u8] = b"AEGIS-DEVICE-KEYSTORE-POSSESSION-V1";
pub const SIGNER_UNAVAILABLE: &str = "device keystore signer is not installed";

pub trait DeviceKey: Send + Sync {
    fn public_point(&self) -> io::Result<[u8; 65]>;
    fn sign(&self, message: &[u8]) -> io::Result<Vec<u8>>;
    fn delete(&self) -> io::Result<()>;
}

static KEY: Mutex<Option<Arc<dyn DeviceKey>>> = Mutex::new(None);
thread_local! {
    static EXTERNAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub fn install(key: Arc<dyn DeviceKey>) {
    *KEY.lock().expect("device key lock") = Some(key);
}

pub fn clear() {
    *KEY.lock().expect("device key lock") = None;
}

pub fn installed() -> bool {
    KEY.lock().expect("device key lock").is_some()
}

fn current() -> io::Result<Arc<dyn DeviceKey>> {
    KEY.lock()
        .expect("device key lock")
        .clone()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "device keystore is not installed"))
}

pub fn public_point() -> io::Result<[u8; 65]> {
    current()?.public_point()
}

pub fn sign(message: &[u8]) -> io::Result<Vec<u8>> {
    current()?.sign(message)
}

pub fn delete_key() -> io::Result<()> {
    match current() {
        Ok(key) => key.delete(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

pub fn external_requested() -> bool {
    EXTERNAL.with(|flag| flag.get())
}

pub fn with_external_key<T>(body: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            EXTERNAL.with(|flag| flag.set(false));
        }
    }
    EXTERNAL.with(|flag| flag.set(true));
    let _reset = Reset;
    body()
}

pub fn csr_pem(device_id: &str) -> io::Result<String> {
    crate::device_signer::csr_pem(Arc::new(KeystoreSigner::open()?), device_id)
}

pub fn prove_possession(point: &[u8; 65]) -> io::Result<()> {
    let signer = KeystoreSigner::open()?;
    if signer.public_key().as_bytes() != point {
        return Err(io::Error::other("device keystore key changed"));
    }
    verify_p256_der(point, POSSESSION, &sign(POSSESSION)?)
}

/// Keystore adapter for the canonical external signer.
///
/// `DeviceKey::sign` returns the DER encoding Android Keystore produces.
/// [`crate::device_signer::DeviceSigner::sign`] must return the 64-byte
/// `r || s` form; this type converts before the canonical encoder turns it
/// back into the DER used on the enrollment wire and by inner TLS.
pub struct KeystoreSigner {
    point: [u8; 65],
}

impl KeystoreSigner {
    pub fn open() -> io::Result<Self> {
        if !installed() {
            return Err(missing_signer());
        }
        let point = public_point()?;
        if point[0] != 0x04 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "keystore point invalid",
            ));
        }
        Ok(Self { point })
    }
}

impl crate::device_signer::DeviceSigner for KeystoreSigner {
    fn public_key(&self) -> aegis_core::secure_channel::enrollment::DevicePublicKey {
        aegis_core::secure_channel::enrollment::DevicePublicKey::EcdsaP256(self.point)
    }

    fn sign(&self, message: &[u8]) -> io::Result<Vec<u8>> {
        let point = public_point()?;
        if point != self.point {
            return Err(io::Error::other("device keystore key changed"));
        }
        Ok(der_to_raw(&sign(message)?)?.to_vec())
    }
}

pub fn same_point(
    key: &aegis_core::secure_channel::enrollment::DevicePublicKey,
    point: &[u8; 65],
) -> bool {
    matches!(
        key,
        aegis_core::secure_channel::enrollment::DevicePublicKey::EcdsaP256(got) if got == point
    )
}

fn missing_signer() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, SIGNER_UNAVAILABLE)
}

fn der_to_raw(signature: &[u8]) -> io::Result<[u8; 64]> {
    if !(8..=72).contains(&signature.len()) || signature.first() != Some(&0x30) {
        return Err(rejected());
    }
    let body_len = signature[1] as usize;
    if signature[1] & 0x80 != 0 || signature.len() != body_len + 2 {
        return Err(rejected());
    }
    let (rest, r) = take_integer(&signature[2..])?;
    let (rest, s) = take_integer(rest)?;
    if !rest.is_empty() {
        return Err(rejected());
    }
    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(&r);
    raw[32..].copy_from_slice(&s);
    Ok(raw)
}

fn take_integer(input: &[u8]) -> io::Result<(&[u8], [u8; 32])> {
    if input.len() < 2 || input[0] != 0x02 {
        return Err(rejected());
    }
    let len = input[1] as usize;
    if len == 0 || len > 33 || input.len() < 2 + len {
        return Err(rejected());
    }
    let content = &input[2..2 + len];
    if content[0] & 0x80 != 0 || (content.len() > 1 && content[0] == 0 && content[1] & 0x80 == 0) {
        return Err(rejected());
    }
    let magnitude = if content[0] == 0 {
        &content[1..]
    } else {
        content
    };
    if magnitude.is_empty() || magnitude.len() > 32 {
        return Err(rejected());
    }
    let mut out = [0u8; 32];
    out[32 - magnitude.len()..].copy_from_slice(magnitude);
    Ok((&input[2 + len..], out))
}

fn verify_p256_der(point: &[u8; 65], message: &[u8], signature: &[u8]) -> io::Result<()> {
    if !(8..=72).contains(&signature.len()) {
        return Err(rejected());
    }
    let provider = aegis_core::tls_provider::inner();
    let scheme = rustls::SignatureScheme::ECDSA_NISTP256_SHA256;
    let algorithm = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(candidate, _)| *candidate == scheme)
        .ok_or_else(|| io::Error::other("signature provider unavailable"))?
        .1
        .iter()
        .find(|algorithm| {
            algorithm.public_key_alg_id() == alg_id::ECDSA_P256
                && algorithm.signature_alg_id() == alg_id::ECDSA_SHA256
        })
        .ok_or_else(|| io::Error::other("signature provider unavailable"))?;
    algorithm
        .verify_signature(point, message, signature)
        .map_err(|_| rejected())
}

fn rejected() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "device signature rejected")
}

pub fn p256_spki(point: &[u8; 65]) -> Vec<u8> {
    let mut out = Vec::with_capacity(91);
    out.extend_from_slice(&[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ]);
    out.extend_from_slice(point);
    out
}

pub fn marker_in(directory: &Path) -> bool {
    directory.join(MARKER).is_file()
}

pub fn signing_key() -> io::Result<Arc<dyn rustls::sign::SigningKey>> {
    Ok(crate::device_signer::signing_key(Arc::new(
        KeystoreSigner::open()?,
    )))
}

#[cfg(any(feature = "chrome-like-quic", feature = "chrome-like-tls"))]
struct KeystoreExternal {
    point: [u8; 65],
}

#[cfg(any(feature = "chrome-like-quic", feature = "chrome-like-tls"))]
impl aegis_quic_boring::verify::ExternalSigner for KeystoreExternal {
    fn public_point(&self) -> Result<[u8; 65], aegis_quic_boring::ExternalSignerError> {
        let point =
            public_point().map_err(|_| aegis_quic_boring::ExternalSignerError::Unavailable)?;
        if point != self.point {
            return Err(aegis_quic_boring::ExternalSignerError::IdentityChanged);
        }
        Ok(point)
    }

    fn sign(
        &self,
        algorithm: u16,
        message: &[u8],
    ) -> Result<Vec<u8>, aegis_quic_boring::ExternalSignerError> {
        if algorithm != aegis_quic_boring::ECDSA_SECP256R1_SHA256 {
            return Err(aegis_quic_boring::ExternalSignerError::UnsupportedAlgorithm);
        }
        let point =
            public_point().map_err(|_| aegis_quic_boring::ExternalSignerError::Unavailable)?;
        if point != self.point {
            return Err(aegis_quic_boring::ExternalSignerError::IdentityChanged);
        }
        sign(message).map_err(|_| aegis_quic_boring::ExternalSignerError::Unavailable)
    }
}

#[cfg(any(feature = "chrome-like-quic", feature = "chrome-like-tls"))]
pub fn external_signer() -> io::Result<Arc<dyn aegis_quic_boring::verify::ExternalSigner>> {
    if !installed() {
        return Err(io::Error::new(io::ErrorKind::NotFound, SIGNER_UNAVAILABLE));
    }
    let point = public_point()?;
    Ok(Arc::new(KeystoreExternal { point }))
}

pub fn load_client(
    settings: &secure_channel::ClientSettings,
) -> io::Result<secure_channel::Client> {
    if settings.cert.parent().is_some_and(marker_in) {
        return secure_channel::Client::load_with_signing_key(settings, signing_key()?);
    }
    secure_channel::Client::load(settings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_to_raw_keeps_strict_der_and_rejects_a_raw_frame() {
        let der = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let raw = der_to_raw(&der).unwrap();
        assert_eq!(raw[31], 1);
        assert_eq!(raw[63], 2);
        assert!(der_to_raw(&raw).is_err());
        assert!(der_to_raw(&[0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]).is_err());
    }

    #[test]
    fn p256_spki_matches_rcgen() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let raw = key.public_key_raw();
        assert_eq!(raw.len(), 65);
        let mut point = [0u8; 65];
        point.copy_from_slice(raw);
        assert_eq!(p256_spki(&point), key.public_key_der());
    }
}
