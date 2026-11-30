//! Enrollment proof bindings. Ed25519 keeps the original transcript. ECDSA P-256
//! uses its own domain and names the new public key. Both verify through the
//! provider lookup shared with CA transition.
use super::invalid;
use rand::RngCore;
use rustls::pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use std::io;
use std::time::{Duration, Instant};

pub const MAX_CSR_BYTES: usize = 64 * 1024;
pub const MAX_FRAME_BYTES: usize = 128 * 1024;
pub const CHALLENGE_SECS: u64 = 30;
const ED25519_DOMAIN: &[u8] = b"AEGIS-ENROLLMENT-ED25519-PROOF-V1\0";
const P256_DOMAIN: &[u8] = b"AEGIS-ENROLLMENT-ECDSA-P256-PROOF-V1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Redeem,
    Renew,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofPurpose {
    Authorize,
    Receipt,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestBinding {
    pub operation: Operation,
    pub request_id: String,
    pub profile_sha256: String,
    pub csr_sha256: String,
    pub predecessor_sha256: Option<String>,
}

pub fn digest(value: &str) -> io::Result<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid("enrollment digest or request identifier invalid"));
    }
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| invalid("enrollment digest invalid"))?;
    Ok(bytes)
}

impl RequestBinding {
    pub fn validate(&self) -> io::Result<()> {
        digest(&self.request_id)?;
        digest(&self.profile_sha256)?;
        digest(&self.csr_sha256)?;
        match (self.operation, &self.predecessor_sha256) {
            (Operation::Redeem, None) => {}
            (Operation::Renew, Some(value)) => {
                digest(value)?;
            }
            _ => return Err(invalid("enrollment predecessor does not match operation")),
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeMessage {
    pub nonce: String,
    pub expires_at_unix_secs: u64,
}

/// This object belongs to exactly one already authenticated inner-TLS
/// connection. A failed attempt also consumes it. Do not serialize or clone it.
pub struct ConnectionChallenge {
    nonce: [u8; 32],
    issued_at: u64,
    expires_at: u64,
    deadline: Instant,
    consumed: bool,
}

pub struct VerifiedProof {
    binding: RequestBinding,
    purpose: ProofPurpose,
    public_key: super::DevicePublicKey,
    issued_at: u64,
    expires_at: u64,
    deadline: Instant,
}

impl VerifiedProof {
    pub fn check(
        &self,
        binding: &RequestBinding,
        public_key: &super::DevicePublicKey,
        now: u64,
        new_issuance: bool,
    ) -> io::Result<()> {
        if &self.binding != binding
            || &self.public_key != public_key
            || now < self.issued_at
            || now >= self.expires_at
            || Instant::now() >= self.deadline
            || (new_issuance && self.purpose != ProofPurpose::Authorize)
        {
            return Err(invalid(
                "enrollment proof is expired or does not match request",
            ));
        }
        Ok(())
    }
}

impl ConnectionChallenge {
    pub fn new(now: u64) -> io::Result<Self> {
        if now == 0 {
            return Err(invalid("enrollment clock invalid"));
        }
        let mut nonce = [0; 32];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        Ok(Self {
            nonce,
            issued_at: now,
            expires_at: now
                .checked_add(CHALLENGE_SECS)
                .ok_or_else(|| invalid("enrollment clock overflow"))?,
            deadline: Instant::now() + Duration::from_secs(CHALLENGE_SECS),
            consumed: false,
        })
    }

    pub fn message(&self) -> ChallengeMessage {
        ChallengeMessage {
            nonce: hex::encode(self.nonce),
            expires_at_unix_secs: self.expires_at,
        }
    }

    pub fn verify(
        &mut self,
        binding: &RequestBinding,
        purpose: ProofPurpose,
        public_key: &super::DevicePublicKey,
        signature: &[u8],
        now: u64,
    ) -> io::Result<VerifiedProof> {
        if std::mem::replace(&mut self.consumed, true)
            || now < self.issued_at
            || now >= self.expires_at
            || Instant::now() >= self.deadline
        {
            return Err(invalid("enrollment challenge expired or consumed"));
        }
        verify_device_signature(
            public_key,
            &proof_transcript(&self.message(), binding, purpose, public_key, now)?,
            signature,
        )?;
        Ok(VerifiedProof {
            binding: binding.clone(),
            purpose,
            public_key: public_key.clone(),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            deadline: self.deadline,
        })
    }
}

/// Bytes covered by a possession proof. An Ed25519 transcript is unchanged.
/// A P-256 transcript uses a separate domain and appends the raw public key,
/// so a predecessor signature names the successor key.
pub fn proof_transcript(
    challenge: &ChallengeMessage,
    binding: &RequestBinding,
    purpose: ProofPurpose,
    public_key: &super::DevicePublicKey,
    now: u64,
) -> io::Result<Vec<u8>> {
    if challenge.expires_at_unix_secs <= now
        || challenge.expires_at_unix_secs > now.saturating_add(CHALLENGE_SECS)
    {
        return Err(invalid("enrollment challenge or key input invalid"));
    }
    let domain = match public_key {
        super::DevicePublicKey::Ed25519(_) => ED25519_DOMAIN,
        super::DevicePublicKey::EcdsaP256(_) => P256_DOMAIN,
    };
    let mut bytes = proof_body(domain, challenge, binding, purpose)?;
    if let super::DevicePublicKey::EcdsaP256(point) = public_key {
        bytes.extend_from_slice(&(point.len() as u32).to_be_bytes());
        bytes.extend_from_slice(point);
    }
    Ok(bytes)
}

fn proof_body(
    domain: &[u8],
    challenge: &ChallengeMessage,
    binding: &RequestBinding,
    purpose: ProofPurpose,
) -> io::Result<Vec<u8>> {
    binding.validate()?;
    let nonce = digest(&challenge.nonce)?;
    let expires = challenge.expires_at_unix_secs.to_be_bytes();
    let mut bytes = domain.to_vec();
    for field in [
        match purpose {
            ProofPurpose::Authorize => b"authorize".as_slice(),
            ProofPurpose::Receipt => b"receipt".as_slice(),
        },
        match binding.operation {
            Operation::Redeem => b"redeem".as_slice(),
            Operation::Renew => b"renew".as_slice(),
        },
        nonce.as_slice(),
        binding.request_id.as_bytes(),
        binding.profile_sha256.as_bytes(),
        binding.csr_sha256.as_bytes(),
        binding
            .predecessor_sha256
            .as_deref()
            .unwrap_or("")
            .as_bytes(),
        expires.as_slice(),
    ] {
        bytes.extend_from_slice(&(field.len() as u32).to_be_bytes());
        bytes.extend_from_slice(field);
    }
    Ok(bytes)
}

pub fn sign_proof(
    key_pem: &[u8],
    challenge: &ChallengeMessage,
    binding: &RequestBinding,
    purpose: ProofPurpose,
    now: u64,
) -> io::Result<Vec<u8>> {
    if key_pem.len() > MAX_CSR_BYTES {
        return Err(invalid("enrollment challenge or key input invalid"));
    }
    let public_key = public_key_from_pem(key_pem)?;
    let message = proof_transcript(challenge, binding, purpose, &public_key, now)?;
    sign_loaded(key_pem, &public_key, &message)
}

/// Sign an already built transcript. The key selects its only scheme:
/// Ed25519 or ECDSA P-256 SHA-256.
pub fn sign_message(key_pem: &[u8], message: &[u8]) -> io::Result<Vec<u8>> {
    if key_pem.len() > MAX_CSR_BYTES {
        return Err(invalid("device key invalid"));
    }
    let public_key = public_key_from_pem(key_pem)?;
    sign_loaded(key_pem, &public_key, message)
}

fn public_key_from_pem(key_pem: &[u8]) -> io::Result<super::DevicePublicKey> {
    let key_text = std::str::from_utf8(key_pem).map_err(|_| invalid("device key invalid"))?;
    let parsed = rcgen::KeyPair::from_pem(key_text).map_err(|_| invalid("device key invalid"))?;
    super::device_public_key(&parsed)
}

fn sign_loaded(
    key_pem: &[u8],
    public_key: &super::DevicePublicKey,
    message: &[u8],
) -> io::Result<Vec<u8>> {
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|_| invalid("device key invalid"))?;
    let signer = super::super::provider()
        .key_provider
        .load_private_key(key)
        .map_err(|_| invalid("device key invalid"))?;
    let (scheme, refused) = match public_key {
        super::DevicePublicKey::Ed25519(_) => (
            rustls::SignatureScheme::ED25519,
            "enrollment requires Ed25519",
        ),
        super::DevicePublicKey::EcdsaP256(_) => (
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            "enrollment requires ECDSA P-256",
        ),
    };
    let signature = signer
        .choose_scheme(&[scheme])
        .ok_or_else(|| invalid(refused))?
        .sign(message)
        .map_err(|_| invalid("enrollment proof signing failed"))?;
    let length_ok = match public_key {
        super::DevicePublicKey::Ed25519(_) => signature.len() == 64,
        super::DevicePublicKey::EcdsaP256(_) => {
            super::ECDSA_P256_SIGNATURE_BYTES.contains(&signature.len())
        }
    };
    if !length_ok {
        return Err(invalid("enrollment proof signature invalid"));
    }
    Ok(signature)
}

/// Both signatures cover one P-256 transcript. The predecessor must be the
/// current Ed25519 key and the successor the new P-256 key.
pub fn verify_predecessor_transition(
    predecessor: &super::DevicePublicKey,
    successor: &super::DevicePublicKey,
    message: &[u8],
    predecessor_signature: &[u8],
    successor_signature: &[u8],
) -> io::Result<()> {
    if !matches!(
        (predecessor, successor),
        (
            super::DevicePublicKey::Ed25519(_),
            super::DevicePublicKey::EcdsaP256(_)
        )
    ) {
        return Err(invalid("enrollment key transition rejected"));
    }
    verify_device_signature(predecessor, message, predecessor_signature)?;
    verify_device_signature(successor, message, successor_signature)?;
    Ok(())
}

fn verify_device_signature(
    public_key: &super::DevicePublicKey,
    message: &[u8],
    signature: &[u8],
) -> io::Result<()> {
    use rustls::pki_types::alg_id;
    let (scheme, key_id, signature_id, length_ok) = match public_key {
        super::DevicePublicKey::Ed25519(_) => (
            rustls::SignatureScheme::ED25519,
            alg_id::ED25519,
            alg_id::ED25519,
            signature.len() == 64,
        ),
        super::DevicePublicKey::EcdsaP256(_) => (
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            alg_id::ECDSA_P256,
            alg_id::ECDSA_SHA256,
            super::ECDSA_P256_SIGNATURE_BYTES.contains(&signature.len()),
        ),
    };
    if !length_ok {
        return Err(invalid("enrollment proof signature invalid"));
    }
    super::verify_provider_signature(
        scheme,
        key_id,
        signature_id,
        public_key.as_bytes(),
        message,
        signature,
    )
    .map_err(|_| invalid("enrollment proof rejected"))
}

#[cfg(test)]
fn verify_ed25519(public_key: &[u8; 32], message: &[u8], signature: &[u8]) -> io::Result<()> {
    verify_device_signature(
        &super::DevicePublicKey::Ed25519(*public_key),
        message,
        signature,
    )
}

/// Verify the existing CSR signature and return its Ed25519 or P-256 key.
/// Requested usages/names remain untrusted; issuer policy selects those fields.
pub fn csr_public_key(csr: &str) -> io::Result<super::DevicePublicKey> {
    let text = csr.trim();
    if csr.len() > MAX_CSR_BYTES
        || !text.starts_with("-----BEGIN CERTIFICATE REQUEST-----")
        || !text.ends_with("-----END CERTIFICATE REQUEST-----")
        || text.matches("-----BEGIN").count() != 1
    {
        return Err(invalid("only one bounded public CSR is accepted"));
    }
    let parsed = rcgen::CertificateSigningRequestParams::from_pem(text)
        .map_err(|_| invalid("CSR signature invalid"))?;
    super::device_public_key(&parsed.public_key)
        .map_err(|_| invalid("enrollment requires Ed25519 or ECDSA P-256"))
}

#[cfg(test)]
#[path = "enrollment_protocol_tests.rs"]
mod tests;
