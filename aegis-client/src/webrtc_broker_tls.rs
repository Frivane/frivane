//! TLS for the private signaling broker, separate from the public SFU WSS.
use std::sync::Arc;
use tokio_rustls::{rustls, TlsConnector};

pub(super) fn from_roots(roots: rustls::RootCertStore) -> anyhow::Result<TlsConnector> {
    let mut tls = rustls::ClientConfig::builder_with_provider(aegis_core::tls_provider::relay())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.resumption = rustls::client::Resumption::disabled();
    tls.enable_early_data = false;
    tls.key_log = Arc::new(rustls::NoKeyLog);
    Ok(TlsConnector::from(Arc::new(tls)))
}

#[cfg(feature = "sfu-media-vp8")]
pub(super) fn from_held_pem(ca: &[u8]) -> anyhow::Result<TlsConnector> {
    from_roots(aegis_core::secure_channel::trust_roots_from_pem(ca)?)
}
