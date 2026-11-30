//! Signed successor for one pinned device CA and its profile digest.
//!
//! The predecessor CA signs a fixed transcript. A client replaces its pin only
//! after that signature verifies against the CA it already holds. TLS bundles
//! that merely contain both certificates do not authorize the replacement.
//!
//! The predecessor CA key decides the signature: Ed25519 (64 bytes) or ECDSA
//! P-256 with SHA-256 (ASN.1 DER, at most 72 bytes). Any other key, and a
//! signature of the other kind, is refused. Since 8 November 2026 the relay CA
//! rotation issues an ECDSA P-256 successor, which signs the next transition.

use super::enrollment::{self, protocol};
use rcgen::{CertificateParams, IsCa, KeyUsagePurpose, PublicKeyData};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;

const DOMAIN: &[u8] = b"AEGIS-CA-TRANSITION-V1\0";
const PROFILE_DOMAIN: &[u8] = b"AEGIS-PROFILE-TRANSITION-V1\0";
const PROFILE_BROWSER_DOMAIN: &[u8] = b"AEGIS-PROFILE-TRANSITION-V2-BROWSER\0";
const MAX_WINDOW_SECS: u64 = 366 * 24 * 3600;
const MAX_PEM: usize = 64 * 1024;
const ED25519_SIGNATURE_BYTES: usize = 64;
/// SEQUENCE { INTEGER r, INTEGER s }: 8 bytes at least, 72 for P-256.
const ECDSA_P256_SIGNATURE_BYTES: std::ops::RangeInclusive<usize> = 8..=72;
/// Hex bounds over both schemes; `PredecessorKey::verify` checks the exact length.
const SIGNATURE_HEX: std::ops::RangeInclusive<usize> = 16..=144;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "CA transition rejected")
}

fn invalid_profile() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "profile transition rejected")
}

/// Public statement. The signature covers the binary transcript, not these JSON bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaTransition {
    pub version: u8,
    pub predecessor_ca_sha256: String,
    pub successor_ca_sha256: String,
    pub predecessor_profile_sha256: String,
    pub successor_profile_sha256: String,
    pub not_before_unix_secs: u64,
    pub not_after_unix_secs: u64,
    pub signature: String,
}

impl CaTransition {
    /// Sign with the predecessor CA key. `now` must fall inside the window, and
    /// both CA certificates must be valid at `now`.
    #[allow(clippy::too_many_arguments)] // Each argument binds a distinct predecessor or successor fact.
    pub fn sign(
        predecessor_ca_pem: &[u8],
        predecessor_key_pem: &[u8],
        successor_ca_pem: &[u8],
        predecessor_profile_sha256: &str,
        successor_profile_sha256: &str,
        not_before_unix_secs: u64,
        not_after_unix_secs: u64,
        now: u64,
    ) -> io::Result<Self> {
        if predecessor_key_pem.len() > MAX_PEM {
            return Err(invalid());
        }
        let mut statement = Self {
            version: 1,
            predecessor_ca_sha256: fingerprint(predecessor_ca_pem)?,
            successor_ca_sha256: fingerprint(successor_ca_pem)?,
            predecessor_profile_sha256: predecessor_profile_sha256.to_owned(),
            successor_profile_sha256: successor_profile_sha256.to_owned(),
            not_before_unix_secs,
            not_after_unix_secs,
            signature: String::new(),
        };
        statement.unsigned_fields()?;
        if now < not_before_unix_secs || now >= not_after_unix_secs {
            return Err(invalid());
        }
        enrollment::validate_issuer_key(predecessor_ca_pem, predecessor_key_pem, now)?;
        ca_valid_at(successor_ca_pem, now)?;
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(predecessor_key_pem)
            .map_err(|_| invalid())?;
        let signer = super::provider()
            .key_provider
            .load_private_key(key)
            .map_err(|_| invalid())?;
        let scheme = ca_public_key(predecessor_ca_pem)?.scheme();
        let signature = signer
            .choose_scheme(&[scheme])
            .ok_or_else(invalid)?
            .sign(&statement.transcript()?)
            .map_err(|_| invalid())?;
        statement.signature = hex::encode(signature);
        statement.verify(predecessor_ca_pem, successor_ca_pem, now)?;
        Ok(statement)
    }

    /// Signature, hashes and window shape. Does not require `now` to be inside
    /// the window, so a retained receipt can still be checked after it closes.
    pub fn verify_binding(
        &self,
        predecessor_ca_pem: &[u8],
        successor_ca_pem: &[u8],
    ) -> io::Result<()> {
        self.fields()?;
        if fingerprint(predecessor_ca_pem)? != self.predecessor_ca_sha256
            || fingerprint(successor_ca_pem)? != self.successor_ca_sha256
        {
            return Err(invalid());
        }
        ca_shape(predecessor_ca_pem)?;
        ca_shape(successor_ca_pem)?;
        let signature = hex::decode(&self.signature).map_err(|_| invalid())?;
        ca_public_key(predecessor_ca_pem)?.verify(&self.transcript()?, &signature)
    }

    /// [`verify_binding`] plus the window and both CA certificates at `now`.
    pub fn verify(
        &self,
        predecessor_ca_pem: &[u8],
        successor_ca_pem: &[u8],
        now: u64,
    ) -> io::Result<()> {
        self.verify_binding(predecessor_ca_pem, successor_ca_pem)?;
        if now < self.not_before_unix_secs || now >= self.not_after_unix_secs {
            return Err(invalid());
        }
        ca_valid_at(predecessor_ca_pem, now)?;
        ca_valid_at(successor_ca_pem, now)?;
        Ok(())
    }

    fn unsigned_fields(&self) -> io::Result<()> {
        if self.version != 1 {
            return Err(invalid());
        }
        protocol::digest(&self.predecessor_ca_sha256).map_err(|_| invalid())?;
        protocol::digest(&self.successor_ca_sha256).map_err(|_| invalid())?;
        protocol::digest(&self.predecessor_profile_sha256).map_err(|_| invalid())?;
        protocol::digest(&self.successor_profile_sha256).map_err(|_| invalid())?;
        if self.predecessor_ca_sha256 == self.successor_ca_sha256
            || self.predecessor_profile_sha256 == self.successor_profile_sha256
            || self.not_after_unix_secs <= self.not_before_unix_secs
            || self.not_after_unix_secs - self.not_before_unix_secs > MAX_WINDOW_SECS
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn fields(&self) -> io::Result<()> {
        self.unsigned_fields()?;
        if !self.signature.len().is_multiple_of(2)
            || !SIGNATURE_HEX.contains(&self.signature.len())
            || !self
                .signature
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn transcript(&self) -> io::Result<Vec<u8>> {
        let mut bytes = DOMAIN.to_vec();
        for field in [
            protocol::digest(&self.predecessor_ca_sha256).map_err(|_| invalid())?,
            protocol::digest(&self.successor_ca_sha256).map_err(|_| invalid())?,
            protocol::digest(&self.predecessor_profile_sha256).map_err(|_| invalid())?,
            protocol::digest(&self.successor_profile_sha256).map_err(|_| invalid())?,
        ] {
            bytes.extend_from_slice(&field);
        }
        bytes.extend_from_slice(&self.not_before_unix_secs.to_be_bytes());
        bytes.extend_from_slice(&self.not_after_unix_secs.to_be_bytes());
        Ok(bytes)
    }
}

/// A distinct, domain-separated authorization to replace only the complete
/// public-profile digest while keeping the pinned device CA unchanged. It is
/// consumed only with a due, authenticated renewal receipt for the predecessor
/// profile; this statement alone never changes an installed identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileTransition {
    pub version: u8,
    pub ca_sha256: String,
    pub predecessor_profile_sha256: String,
    pub successor_profile_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor_browser_profile_id: Option<String>,
    pub not_before_unix_secs: u64,
    pub not_after_unix_secs: u64,
    pub signature: String,
}

impl ProfileTransition {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        ca_pem: &[u8],
        ca_key_pem: &[u8],
        predecessor_profile_sha256: &str,
        successor_profile_sha256: &str,
        not_before_unix_secs: u64,
        not_after_unix_secs: u64,
        now: u64,
    ) -> io::Result<Self> {
        Self::sign_inner(
            ca_pem,
            ca_key_pem,
            predecessor_profile_sha256,
            successor_profile_sha256,
            None,
            not_before_unix_secs,
            not_after_unix_secs,
            now,
        )
    }

    /// Version 2 signs the successor catalog ID as well as the bundle digest.
    /// Use for a browser ID change; version 1 remains the same-ID legacy form.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_browser_id(
        ca_pem: &[u8],
        ca_key_pem: &[u8],
        predecessor_profile_sha256: &str,
        successor_profile_sha256: &str,
        successor_browser_profile_id: &str,
        not_before_unix_secs: u64,
        not_after_unix_secs: u64,
        now: u64,
    ) -> io::Result<Self> {
        Self::sign_inner(
            ca_pem,
            ca_key_pem,
            predecessor_profile_sha256,
            successor_profile_sha256,
            Some(successor_browser_profile_id),
            not_before_unix_secs,
            not_after_unix_secs,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_inner(
        ca_pem: &[u8],
        ca_key_pem: &[u8],
        predecessor_profile_sha256: &str,
        successor_profile_sha256: &str,
        successor_browser_profile_id: Option<&str>,
        not_before_unix_secs: u64,
        not_after_unix_secs: u64,
        now: u64,
    ) -> io::Result<Self> {
        if ca_key_pem.len() > MAX_PEM {
            return Err(invalid_profile());
        }
        let mut statement = Self {
            version: if successor_browser_profile_id.is_some() {
                2
            } else {
                1
            },
            ca_sha256: fingerprint(ca_pem).map_err(|_| invalid_profile())?,
            predecessor_profile_sha256: predecessor_profile_sha256.to_owned(),
            successor_profile_sha256: successor_profile_sha256.to_owned(),
            successor_browser_profile_id: successor_browser_profile_id.map(str::to_owned),
            not_before_unix_secs,
            not_after_unix_secs,
            signature: String::new(),
        };
        statement.unsigned_fields()?;
        if now < not_before_unix_secs || now >= not_after_unix_secs {
            return Err(invalid_profile());
        }
        enrollment::validate_issuer_key(ca_pem, ca_key_pem, now).map_err(|_| invalid_profile())?;
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(ca_key_pem)
            .map_err(|_| invalid_profile())?;
        let signer = super::provider()
            .key_provider
            .load_private_key(key)
            .map_err(|_| invalid_profile())?;
        let scheme = ca_public_key(ca_pem)
            .map_err(|_| invalid_profile())?
            .scheme();
        statement.signature = hex::encode(
            signer
                .choose_scheme(&[scheme])
                .ok_or_else(invalid_profile)?
                .sign(&statement.transcript()?)
                .map_err(|_| invalid_profile())?,
        );
        statement.verify(ca_pem, now)?;
        Ok(statement)
    }

    /// Check signature and exact CA/profile binding without requiring the
    /// current time to remain inside the window. Durable receipt recovery may
    /// finish after expiry, but cannot initiate another authorization then.
    pub fn verify_binding(&self, ca_pem: &[u8]) -> io::Result<()> {
        self.fields()?;
        if fingerprint(ca_pem).map_err(|_| invalid_profile())? != self.ca_sha256 {
            return Err(invalid_profile());
        }
        ca_shape(ca_pem).map_err(|_| invalid_profile())?;
        let signature = hex::decode(&self.signature).map_err(|_| invalid_profile())?;
        ca_public_key(ca_pem)
            .map_err(|_| invalid_profile())?
            .verify(&self.transcript()?, &signature)
            .map_err(|_| invalid_profile())
    }

    pub fn verify(&self, ca_pem: &[u8], now: u64) -> io::Result<()> {
        self.verify_binding(ca_pem)?;
        if now < self.not_before_unix_secs || now >= self.not_after_unix_secs {
            return Err(invalid_profile());
        }
        ca_valid_at(ca_pem, now).map_err(|_| invalid_profile())
    }

    fn unsigned_fields(&self) -> io::Result<()> {
        if !matches!(
            (self.version, self.successor_browser_profile_id.as_deref()),
            (1, None) | (2, Some(_))
        ) {
            return Err(invalid_profile());
        }
        if let Some(id) = self.successor_browser_profile_id.as_deref() {
            if id.is_empty()
                || id.len() > 128
                || !id.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'-'
                        || byte == b'.'
                })
            {
                return Err(invalid_profile());
            }
        }
        for digest in [
            &self.ca_sha256,
            &self.predecessor_profile_sha256,
            &self.successor_profile_sha256,
        ] {
            protocol::digest(digest).map_err(|_| invalid_profile())?;
        }
        if self.predecessor_profile_sha256 == self.successor_profile_sha256
            || self.not_after_unix_secs <= self.not_before_unix_secs
            || self.not_after_unix_secs - self.not_before_unix_secs > MAX_WINDOW_SECS
        {
            return Err(invalid_profile());
        }
        Ok(())
    }

    fn fields(&self) -> io::Result<()> {
        self.unsigned_fields()?;
        if !self.signature.len().is_multiple_of(2)
            || !SIGNATURE_HEX.contains(&self.signature.len())
            || !self
                .signature
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(invalid_profile());
        }
        Ok(())
    }

    fn transcript(&self) -> io::Result<Vec<u8>> {
        let mut bytes = if self.version == 2 {
            PROFILE_BROWSER_DOMAIN.to_vec()
        } else {
            PROFILE_DOMAIN.to_vec()
        };
        for digest in [
            &self.ca_sha256,
            &self.predecessor_profile_sha256,
            &self.successor_profile_sha256,
        ] {
            bytes.extend_from_slice(&protocol::digest(digest).map_err(|_| invalid_profile())?);
        }
        bytes.extend_from_slice(&self.not_before_unix_secs.to_be_bytes());
        bytes.extend_from_slice(&self.not_after_unix_secs.to_be_bytes());
        if let Some(id) = self.successor_browser_profile_id.as_deref() {
            bytes.push(u8::try_from(id.len()).map_err(|_| invalid_profile())?);
            bytes.extend_from_slice(id.as_bytes());
        }
        Ok(bytes)
    }
}

fn fingerprint(pem: &[u8]) -> io::Result<String> {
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

fn ca_shape(pem: &[u8]) -> io::Result<()> {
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

fn ca_valid_at(pem: &[u8], now: u64) -> io::Result<()> {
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
enum PredecessorKey {
    Ed25519([u8; 32]),
    /// Uncompressed SEC1 point, 65 bytes.
    EcdsaP256(Vec<u8>),
}

impl PredecessorKey {
    fn scheme(&self) -> rustls::SignatureScheme {
        match self {
            Self::Ed25519(_) => rustls::SignatureScheme::ED25519,
            Self::EcdsaP256(_) => rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
        }
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> io::Result<()> {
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

fn ca_public_key(pem: &[u8]) -> io::Result<PredecessorKey> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};

    fn ca_with(algorithm: &'static rcgen::SignatureAlgorithm) -> (String, String) {
        let key = KeyPair::generate_for(algorithm).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let certificate = params.self_signed(&key).unwrap().pem();
        (certificate, key.serialize_pem())
    }

    fn ca() -> (String, String) {
        ca_with(&rcgen::PKCS_ED25519)
    }

    const NOW: u64 = 1_700_000_000;

    #[test]
    fn same_ca_profile_transition_has_a_distinct_signed_domain_and_bounded_window() {
        let (ca, key) = ca();
        let old = "ab".repeat(32);
        let new = "cd".repeat(32);
        // A CA rotation must never be used to authorize a same-CA profile swap.
        assert!(CaTransition::sign(
            ca.as_bytes(),
            key.as_bytes(),
            ca.as_bytes(),
            &old,
            &new,
            NOW,
            NOW + 3600,
            NOW + 10,
        )
        .is_err());
        let statement = ProfileTransition::sign(
            ca.as_bytes(),
            key.as_bytes(),
            &old,
            &new,
            NOW,
            NOW + 3600,
            NOW + 10,
        )
        .unwrap();
        statement.verify(ca.as_bytes(), NOW + 10).unwrap();
        assert!(statement.verify(ca.as_bytes(), NOW + 3600).is_err());
        let mut wrong_predecessor = statement.clone();
        wrong_predecessor.predecessor_profile_sha256 = "ef".repeat(32);
        assert!(wrong_predecessor.verify(ca.as_bytes(), NOW + 10).is_err());
        let mut rollback = statement.clone();
        rollback.successor_profile_sha256 = old;
        assert!(rollback.verify(ca.as_bytes(), NOW + 10).is_err());
        assert!(
            serde_json::from_slice::<CaTransition>(&serde_json::to_vec(&statement).unwrap())
                .is_err()
        );
    }

    #[test]
    fn browser_profile_transition_v2_signs_exact_successor_id() {
        let (ca, key) = ca();
        let old = "ab".repeat(32);
        let new = "cd".repeat(32);
        let statement = ProfileTransition::sign_with_browser_id(
            ca.as_bytes(),
            key.as_bytes(),
            &old,
            &new,
            "chrome-158-test-only",
            NOW,
            NOW + 3600,
            NOW + 10,
        )
        .unwrap();
        statement.verify(ca.as_bytes(), NOW + 10).unwrap();
        let mut without_id = statement.clone();
        without_id.successor_browser_profile_id = None;
        assert!(without_id.verify(ca.as_bytes(), NOW + 10).is_err());
        let mut wrong_id = statement.clone();
        wrong_id.successor_browser_profile_id = Some("chrome-157-test-only".into());
        assert!(wrong_id.verify(ca.as_bytes(), NOW + 10).is_err());
        let mut version_downgrade = statement.clone();
        version_downgrade.version = 1;
        assert!(version_downgrade.verify(ca.as_bytes(), NOW + 10).is_err());
        let decoded: ProfileTransition =
            serde_json::from_slice(&serde_json::to_vec(&statement).unwrap()).unwrap();
        assert_eq!(decoded, statement);
    }

    fn sign(predecessor: &str, key: &str, successor: &str) -> io::Result<CaTransition> {
        CaTransition::sign(
            predecessor.as_bytes(),
            key.as_bytes(),
            successor.as_bytes(),
            &"ab".repeat(32),
            &"cd".repeat(32),
            NOW,
            NOW + 3600,
            NOW + 10,
        )
    }

    fn rejects_tampering(statement: &CaTransition, predecessor: &str, successor: &str) {
        let verify = |candidate: &CaTransition| {
            candidate.verify(predecessor.as_bytes(), successor.as_bytes(), NOW + 10)
        };
        verify(statement).unwrap();
        let mut flipped = statement.clone();
        let last = flipped.signature.len() - 2;
        let byte = u8::from_str_radix(&flipped.signature[last..], 16).unwrap() ^ 1;
        flipped
            .signature
            .replace_range(last.., &format!("{byte:02x}"));
        assert!(verify(&flipped).is_err());
        let mut moved = statement.clone();
        moved.not_after_unix_secs += 1;
        assert!(verify(&moved).is_err());
        for length in [0usize, 7, 63, 65, 73] {
            let mut resized = statement.clone();
            resized.signature = "11".repeat(length);
            assert!(
                verify(&resized).is_err(),
                "{length}-byte signature accepted"
            );
        }
        let mut odd = statement.clone();
        odd.signature.push('0');
        assert!(verify(&odd).is_err());
    }

    #[test]
    fn predecessor_signature_binds_the_successor_and_rejects_a_different_key() {
        let (predecessor, key) = ca();
        let (successor, other_key) = ca();
        let now = 1_700_000_000u64;
        let old_profile = "ab".repeat(32);
        let new_profile = "cd".repeat(32);
        let statement = CaTransition::sign(
            predecessor.as_bytes(),
            key.as_bytes(),
            successor.as_bytes(),
            &old_profile,
            &new_profile,
            now,
            now + 3600,
            now + 10,
        )
        .unwrap();
        statement
            .verify(predecessor.as_bytes(), successor.as_bytes(), now + 10)
            .unwrap();
        statement
            .verify_binding(predecessor.as_bytes(), successor.as_bytes())
            .unwrap();
        assert!(statement
            .verify(predecessor.as_bytes(), successor.as_bytes(), now + 3600)
            .is_err());
        assert!(CaTransition::sign(
            predecessor.as_bytes(),
            other_key.as_bytes(),
            successor.as_bytes(),
            &old_profile,
            &new_profile,
            now,
            now + 3600,
            now + 10,
        )
        .is_err());
        let mut flipped = statement.clone();
        flipped.signature.replace_range(0..2, "00");
        assert!(flipped
            .verify(predecessor.as_bytes(), successor.as_bytes(), now + 10)
            .is_err());
    }

    /// The 8 November 2026 rotation: the Ed25519 CA signs an ECDSA P-256 successor.
    #[test]
    fn ed25519_predecessor_signs_an_ecdsa_p256_successor() {
        let (predecessor, key) = ca();
        let (successor, successor_key) = ca_with(&rcgen::PKCS_ECDSA_P256_SHA256);
        let statement = sign(&predecessor, &key, &successor).unwrap();
        assert_eq!(statement.signature.len(), 2 * ED25519_SIGNATURE_BYTES);
        rejects_tampering(&statement, &predecessor, &successor);
        // The successor key cannot sign for the predecessor.
        assert!(sign(&predecessor, &successor_key, &successor).is_err());
        // Swapping the roles of the two certificates does not verify.
        assert!(statement
            .verify(successor.as_bytes(), predecessor.as_bytes(), NOW + 10)
            .is_err());
    }

    /// The rotation after it: the ECDSA P-256 CA signs its own successor.
    #[test]
    fn ecdsa_p256_predecessor_signs_the_next_transition() {
        let (predecessor, key) = ca_with(&rcgen::PKCS_ECDSA_P256_SHA256);
        let (other, other_key) = ca_with(&rcgen::PKCS_ECDSA_P256_SHA256);
        for successor_algorithm in [&rcgen::PKCS_ECDSA_P256_SHA256, &rcgen::PKCS_ED25519] {
            let (successor, _) = ca_with(successor_algorithm);
            let statement = sign(&predecessor, &key, &successor).unwrap();
            let signature = hex::decode(&statement.signature).unwrap();
            assert_eq!(signature[0], 0x30, "ECDSA signature is ASN.1 DER");
            assert!(ECDSA_P256_SIGNATURE_BYTES.contains(&signature.len()));
            rejects_tampering(&statement, &predecessor, &successor);
            assert!(sign(&predecessor, &other_key, &successor).is_err());
            // A valid signature by another P-256 CA is not this predecessor's.
            let foreign = sign(&other, &other_key, &successor).unwrap();
            let mut substituted = statement.clone();
            substituted.signature = foreign.signature;
            assert!(substituted
                .verify(predecessor.as_bytes(), successor.as_bytes(), NOW + 10)
                .is_err());
        }
    }

    #[test]
    fn other_predecessor_keys_are_refused() {
        let (successor, _) = ca_with(&rcgen::PKCS_ECDSA_P256_SHA256);
        let (p384, p384_key) = ca_with(&rcgen::PKCS_ECDSA_P384_SHA384);
        assert!(sign(&p384, &p384_key, &successor).is_err());
        // An Ed25519-signed statement does not verify against a P-384 CA
        // that claims the same position.
        let (predecessor, key) = ca();
        let mut statement = sign(&predecessor, &key, &successor).unwrap();
        statement.predecessor_ca_sha256 = fingerprint(p384.as_bytes()).unwrap();
        assert!(statement
            .verify(p384.as_bytes(), successor.as_bytes(), NOW + 10)
            .is_err());
    }
}
