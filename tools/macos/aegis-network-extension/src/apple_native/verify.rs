//! Explicit WebPKI roots; no SecTrustEvaluate or system trust-store decision.
use super::ffi;
use std::sync::Arc;
use tokio_rustls::rustls::{
    self,
    client::danger::ServerCertVerifier,
    pki_types::{CertificateDer, ServerName, UnixTime},
};

pub(super) fn verifier(
    roots: rustls::RootCertStore,
) -> std::io::Result<Arc<dyn ServerCertVerifier>> {
    rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .map(|v| v as Arc<dyn ServerCertVerifier>)
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "apple_native_roots_invalid",
        )
    })
}

struct Cf(ffi::CfRaw);
impl Drop for Cf {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: owns a +1 CF reference.
            unsafe { ffi::CFRelease(self.0) }
        }
    }
}

/// Called synchronously inside the Security verify callback. Every pointer is
/// borrowed only for this call; copied DER is bounded before allocation.
pub(super) unsafe fn accepted(
    trust: ffi::Raw,
    name: &ServerName<'_>,
    verifier: &dyn ServerCertVerifier,
) -> bool {
    let trust = Cf(ffi::sec_trust_copy_ref(trust));
    if trust.0.is_null() {
        return false;
    }
    let chain = Cf(ffi::SecTrustCopyCertificateChain(trust.0));
    if chain.0.is_null() {
        return false;
    }
    let count = ffi::CFArrayGetCount(chain.0);
    if !(1..=16).contains(&count) {
        return false;
    }
    let mut der = Vec::new();
    let mut total = 0;
    for index in 0..count {
        let cert = ffi::CFArrayGetValueAtIndex(chain.0, index);
        if cert.is_null() {
            return false;
        }
        let data = Cf(ffi::SecCertificateCopyData(cert));
        if data.0.is_null() {
            return false;
        }
        let size = ffi::CFDataGetLength(data.0);
        if !(1..=262_144).contains(&size) {
            return false;
        }
        total += size;
        if total > 1_048_576 {
            return false;
        }
        let bytes = ffi::CFDataGetBytePtr(data.0);
        if bytes.is_null() {
            return false;
        }
        der.push(CertificateDer::from(
            std::slice::from_raw_parts(bytes, size as usize).to_vec(),
        ));
    }
    verifier
        .verify_server_cert(&der[0], &der[1..], name, &[], UnixTime::now())
        .is_ok()
}
