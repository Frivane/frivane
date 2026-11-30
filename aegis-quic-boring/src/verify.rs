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

/// A client certificate chain (leaf first) and its private key, both DER.
/// The key is PKCS#8 or a traditional EC/RSA encoding and is zeroed on drop.
pub struct ClientIdentity {
    pub chain: Vec<Vec<u8>>,
    pub key: zeroize::Zeroizing<Vec<u8>>,
}
