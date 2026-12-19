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

/// Check private RPC transport before the first admission or signaling byte.
pub(super) async fn connect(
    connector: &TlsConnector,
    name: rustls::pki_types::ServerName<'static>,
    tcp: tokio::net::TcpStream,
) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let tls = connector
        .connect(name, tcp)
        .await
        .map_err(aegis_core::unproven_alert::handshake_failed)?;
    aegis_core::secure_channel::kx_floor::KxFloorGate::default().check(tls.get_ref().1)?;
    Ok(tls)
}
