//! Shared CA key and signature checks for signed statements.

use super::enrollment;
use rcgen::{CertificateParams, IsCa, KeyUsagePurpose, PublicKeyData};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use sha2::{Digest, Sha256};
use std::io;

pub(super) const MAX_PEM: usize = 64 * 1024;
pub(super) const ED25519_SIGNATURE_BYTES: usize = 64;
/// SEQUENCE { INTEGER r, INTEGER s }: 8 bytes at least, 72 for P-256.
pub(super) const ECDSA_P256_SIGNATURE_BYTES: std::ops::RangeInclusive<usize> = 8..=72;
/// Hex bounds over both schemes; `PredecessorKey::verify` checks the exact length.
pub(super) const SIGNATURE_HEX: std::ops::RangeInclusive<usize> = 16..=144;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "CA transition rejected")
}

pub(super) fn fingerprint(pem: &[u8]) -> io::Result<String> {
    if pem.is_empty() || pem.len() > MAX_PEM {
        return Err(invalid());
    }
    Ok(hex::encode(Sha256::digest(pem)))
}

fn one_certificate(pem: &[u8]) -> io::Result<CertificateDer<'static>> {
    if pem.len() > MAX_PEM {
        return Err(invalid());
    }
    let certificates = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    if certificates.len() != 1 {
        return Err(invalid());
    }
    certificates.into_iter().next().ok_or_else(invalid)
}

pub(super) fn ca_shape(pem: &[u8]) -> io::Result<()> {
    enrollment::validate_device_ca(pem).map_err(|_| invalid())?;
    let params =
        CertificateParams::from_ca_cert_der(&one_certificate(pem)?).map_err(|_| invalid())?;
    if !matches!(params.is_ca, IsCa::Ca(_))
        || (!params.key_usages.is_empty()
            && !params.key_usages.contains(&KeyUsagePurpose::KeyCertSign))
    {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn ca_valid_at(pem: &[u8], now: u64) -> io::Result<()> {
    ca_shape(pem)?;
    let params =
        CertificateParams::from_ca_cert_der(&one_certificate(pem)?).map_err(|_| invalid())?;
    let now = i64::try_from(now).map_err(|_| invalid())?;
    if now < params.not_before.unix_timestamp() || now >= params.not_after.unix_timestamp() {
        return Err(invalid());
    }
    Ok(())
}

/// The predecessor CA public key, which fixes the transition signature scheme.
pub(super) enum PredecessorKey {
    Ed25519([u8; 32]),
    /// Uncompressed SEC1 point, 65 bytes.
    EcdsaP256(Vec<u8>),
}

impl PredecessorKey {
    pub(super) fn scheme(&self) -> rustls::SignatureScheme {
        match self {
            Self::Ed25519(_) => rustls::SignatureScheme::ED25519,
            Self::EcdsaP256(_) => rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
        }
    }

    pub(super) fn verify(&self, message: &[u8], signature: &[u8]) -> io::Result<()> {
        use rustls::pki_types::alg_id;
        let (public_key, key_id, signature_id, length_ok) = match self {
            Self::Ed25519(key) => (
                &key[..],
                alg_id::ED25519,
                alg_id::ED25519,
                signature.len() == ED25519_SIGNATURE_BYTES,
            ),
            Self::EcdsaP256(key) => (
                &key[..],
                alg_id::ECDSA_P256,
                alg_id::ECDSA_SHA256,
                ECDSA_P256_SIGNATURE_BYTES.contains(&signature.len()),
            ),
        };
        if !length_ok {
            return Err(invalid());
        }
        super::enrollment::verify_provider_signature(
            self.scheme(),
            key_id,
            signature_id,
            public_key,
            message,
            signature,
        )
        .map_err(|_| invalid())
    }
}

pub(super) fn ca_public_key(pem: &[u8]) -> io::Result<PredecessorKey> {
    let certificate = one_certificate(pem)?;
    let parsed =
        rustls::server::ParsedCertificate::try_from(&certificate).map_err(|_| invalid())?;
    let spki = rcgen::SubjectPublicKeyInfo::from_der(parsed.subject_public_key_info().as_ref())
        .map_err(|_| invalid())?;
    if spki.algorithm() == &rcgen::PKCS_ED25519 {
        return Ok(PredecessorKey::Ed25519(
            spki.der_bytes().try_into().map_err(|_| invalid())?,
        ));
    }
    if spki.algorithm() == &rcgen::PKCS_ECDSA_P256_SHA256
        && spki.der_bytes().len() == 65
        && spki.der_bytes()[0] == 0x04
    {
        return Ok(PredecessorKey::EcdsaP256(spki.der_bytes().to_vec()));
    }
    Err(invalid())
}
