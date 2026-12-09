//! Application-owned peer verification and client identity.
//!
//! With [`crate::config::ctx::Trust::Verifier`] AWS-LC's own trust store is
//! never loaded: the verifier sees the peer chain in AWS-LC's certificate
//! callback and is the only authority. The CertificateVerify signature is
//! still checked by AWS-LC with the leaf key, as for any custom verifier.

/// Decides whether a peer chain authenticates `server_name`.
pub trait PeerVerifier: Send + Sync {
    /// `chain[0]` is the DER leaf, the rest the presented intermediates.
    /// `server_name` is the name or IP the connection was opened for. A
    /// refusal returns the TLS alert to send.
    fn verify(&self, chain: &[&[u8]], server_name: &str) -> Result<(), u8>;
}

/// TLS 1.3 `ecdsa_secp256r1_sha256`. The only scheme a keystore P-256 key can
/// produce. BoringSSL passes the unhashed transcript; the signer hashes it.
pub const ECDSA_SECP256R1_SHA256: u16 = 0x0403;

/// A refused operation on an application-owned, non-exportable key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalSignerError {
    Unavailable,
    IdentityChanged,
    UnsupportedAlgorithm,
}

impl std::fmt::Display for ExternalSignerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "external signer unavailable",
            Self::IdentityChanged => "external signer identity changed",
            Self::UnsupportedAlgorithm => "external signer algorithm unsupported",
        })
    }
}

impl std::error::Error for ExternalSignerError {}

/// Signs a TLS 1.3 CertificateVerify without ever exposing private-key bytes.
///
/// `message` is the same input EVP_DigestSign would hash. The returned bytes
/// are a DER-encoded ECDSA signature.
pub trait ExternalSigner: Send + Sync {
    fn public_point(&self) -> Result<[u8; 65], ExternalSignerError>;
    fn sign(&self, algorithm: u16, message: &[u8]) -> Result<Vec<u8>, ExternalSignerError>;
}

/// A client certificate chain (leaf first) and its private key, both DER.
/// The key is PKCS#8 or a traditional EC/RSA encoding and is zeroed on drop.
///
/// `external` replaces `key`. Exactly one is set: a raw key, or a signer
/// whose private key never enters this process. An external identity must
/// carry an empty `key`.
pub struct ClientIdentity {
    pub chain: Vec<Vec<u8>>,
    pub key: zeroize::Zeroizing<Vec<u8>>,
    pub external: Option<std::sync::Arc<dyn ExternalSigner>>,
}
