//! In-memory current-device denial inside TLS. WebPKI and proof verification
//! remain mandatory; post-handshake live lease acquisition still repeats checks.
use super::registry::RuntimeRegistry;
use rustls::{
    client::danger::HandshakeSignatureValid,
    pki_types::{CertificateDer, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
    DigitallySignedStruct, DistinguishedName, Error, SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, sync::Arc};

pub(super) struct CurrentDeviceVerifier {
    delegate: Arc<dyn ClientCertVerifier>,
    allowed: Arc<HashSet<[u8; 32]>>,
    registry: Option<RuntimeRegistry>,
}

impl std::fmt::Debug for CurrentDeviceVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CurrentDeviceVerifier([redacted])")
    }
}

impl CurrentDeviceVerifier {
    pub(super) fn new(
        delegate: Arc<dyn ClientCertVerifier>,
        allowed: Arc<HashSet<[u8; 32]>>,
        registry: Option<RuntimeRegistry>,
    ) -> Self {
        Self {
            delegate,
            allowed,
            registry,
        }
    }
}

impl ClientCertVerifier for CurrentDeviceVerifier {
    fn offer_client_auth(&self) -> bool {
        self.delegate.offer_client_auth()
    }
    fn client_auth_mandatory(&self) -> bool {
        self.delegate.client_auth_mandatory()
    }
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.delegate.root_hint_subjects()
    }
    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let verified = self.delegate.verify_client_cert(leaf, intermediates, now)?;
        let hash: [u8; 32] = Sha256::digest(leaf.as_ref()).into();
        let allowed = if let Some(registry) = &self.registry {
            match registry.check_current(hash) {
                Ok(()) => true,
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => false,
                // A stale/absent watcher is not proof of bad credentials and
                // must not be charged as a certificate failure by the caller.
                Err(_) => return Err(Error::General("device policy unavailable".into())),
            }
        } else {
            self.allowed.contains(&hash)
        };
        if !allowed {
            return Err(Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(verified)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.delegate.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.delegate.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.delegate.supported_verify_schemes()
    }
    fn requires_raw_public_keys(&self) -> bool {
        self.delegate.requires_raw_public_keys()
    }
}
