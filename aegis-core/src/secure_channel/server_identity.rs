//! Feature-aware server identity setup; callers retain all verifier/session policy.
use rustls::{
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::ResolvesServerCert,
};
use std::{io, path::Path, sync::Arc};

pub fn resolver(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    provider: &CryptoProvider,
    path: &Path,
) -> io::Result<Arc<dyn ResolvesServerCert>> {
    #[cfg(feature = "device-enrollment")]
    {
        let resolver = super::certificate_reload::ReloadingCertificate::new(certs, key, provider)?;
        resolver.watch(path.to_owned())?;
        Ok(resolver)
    }
    #[cfg(not(feature = "device-enrollment"))]
    {
        let _ = path;
        let certified = rustls::sign::CertifiedKey::from_der(certs, key, provider)
            .map_err(|_| io::Error::other("invalid server identity"))?;
        Ok(Arc::new(rustls::sign::SingleCertAndKey::from(certified)))
    }
}
