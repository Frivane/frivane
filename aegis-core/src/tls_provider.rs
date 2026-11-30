//! The explicit rustls crypto providers of AEGIS's own TLS endpoints.
//!
//! Every relay-side configuration and the device inner TLS name a provider
//! from this module. None reads the process default, so no
//! `CryptoProvider::install_default` call, ring or aws-lc-rs, in any order,
//! can change what a configuration offers or accepts.
//!
//! Key exchange is hybrid post-quantum first: X25519MLKEM768 (0x11ec), then
//! X25519. A rustls server picks the first group in the client's
//! supported_groups that it also supports, so a Chrome-class client, which
//! lists X25519MLKEM768 first, gets the hybrid group, and a client without
//! ML-KEM gets X25519 as before. A client with these groups sends the X25519
//! component of its hybrid share as a second key share, so a server without
//! ML-KEM answers X25519 with no HelloRetryRequest.
//!
//! Only key exchange changes. Signature verification keeps the classical
//! algorithm set the ring provider accepted (ECDSA P-256/P-384, Ed25519,
//! RSA), here implemented by aws-lc-rs, so the certificates accepted and
//! refused and the advertised signature_algorithms are the same as before.
//! The client side of the outer TLS is not here: the rustls and Chrome-class
//! outer ClientHellos are unchanged.

use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::SignatureVerificationAlgorithm;
use rustls::SignatureScheme;
use std::sync::{Arc, OnceLock};

type Algorithm = &'static dyn SignatureVerificationAlgorithm;

/// Relay-side TLS: the relay's outer TLS (TCP and QUIC), the enrollment
/// authority's outer TLS, and the relay's own TLS clients (enrollment
/// forwarding, SFU bootstrap). aws-lc-rs default cipher suites, whose order
/// equals ring's; groups in Chrome 157's order.
pub fn relay() -> Arc<CryptoProvider> {
    static RELAY: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    RELAY
        .get_or_init(|| {
            let mut provider = aws_lc_rs::default_provider();
            provider.kx_groups = relay_kx_groups();
            provider.signature_verification_algorithms = classic_signature_algorithms();
            Arc::new(provider)
        })
        .clone()
}

/// Device-authenticated inner TLS 1.3 and the enrollment TLS, on the client,
/// the relay, the authority and the macOS network extension: ChaCha20-Poly1305
/// then AES-128-GCM; X25519MLKEM768 then X25519.
pub fn inner() -> Arc<CryptoProvider> {
    static INNER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    INNER
        .get_or_init(|| {
            let mut provider = aws_lc_rs::default_provider();
            provider.cipher_suites = vec![
                aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            ];
            provider.kx_groups = vec![
                aws_lc_rs::kx_group::X25519MLKEM768,
                aws_lc_rs::kx_group::X25519,
            ];
            provider.signature_verification_algorithms = classic_signature_algorithms();
            Arc::new(provider)
        })
        .clone()
}

fn relay_kx_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
        aws_lc_rs::kx_group::SECP384R1,
    ]
}

/// The ring provider's verification set, in ring's order, each algorithm
/// implemented by aws-lc-rs where aws-lc-rs has exactly one algorithm with the
/// same public key and signature algorithm identifiers (which is how webpki
/// selects them). Otherwise that entry keeps ring's own implementation, so the
/// set of accepted certificates stays ring's in every build and nothing here
/// can stop the process; a test proves every entry is aws-lc-rs today.
fn classic_signature_algorithms() -> WebPkiSupportedAlgorithms {
    static ALL: OnceLock<Vec<Algorithm>> = OnceLock::new();
    static SCHEMES: OnceLock<Vec<(SignatureScheme, Vec<Algorithm>)>> = OnceLock::new();
    static MAPPING: OnceLock<Vec<(SignatureScheme, &'static [Algorithm])>> = OnceLock::new();
    let classic = rustls::crypto::ring::default_provider().signature_verification_algorithms;
    let all = ALL.get_or_init(|| {
        classic
            .all
            .iter()
            .map(|alg| aws_lc_or_classic(*alg))
            .collect()
    });
    let schemes = SCHEMES.get_or_init(|| {
        classic
            .mapping
            .iter()
            .map(|(scheme, algs)| {
                (
                    *scheme,
                    algs.iter().map(|alg| aws_lc_or_classic(*alg)).collect(),
                )
            })
            .collect()
    });
    let mapping = MAPPING.get_or_init(|| {
        schemes
            .iter()
            .map(|(scheme, algs)| (*scheme, algs.as_slice()))
            .collect()
    });
    WebPkiSupportedAlgorithms {
        all: all.as_slice(),
        mapping: mapping.as_slice(),
    }
}

fn aws_lc_or_classic(classic: Algorithm) -> Algorithm {
    equivalent_or_classic(
        classic,
        aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .all,
    )
}

/// The one candidate with `classic`'s identifier pair, else `classic` itself.
fn equivalent_or_classic(classic: Algorithm, candidates: &[Algorithm]) -> Algorithm {
    unique_equivalent(classic, candidates).unwrap_or(classic)
}

fn unique_equivalent(classic: Algorithm, candidates: &[Algorithm]) -> Option<Algorithm> {
    let mut matches = candidates.iter().filter(|candidate| {
        candidate.public_key_alg_id() == classic.public_key_alg_id()
            && candidate.signature_alg_id() == classic.signature_alg_id()
    });
    match (matches.next(), matches.next()) {
        (Some(only), None) => Some(*only),
        _ => None,
    }
}

#[cfg(test)]
#[path = "tls_provider_tests.rs"]
mod tests;
