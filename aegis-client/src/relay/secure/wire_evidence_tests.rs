//! Explicit lab-only actor. It cannot run in ordinary tests or installed builds.
use super::{explicit_outer_tls, tests::configs};
use std::{net::SocketAddr, time::Duration};

#[tokio::test]
#[ignore = "requires pinned client-mode rootless observer and fresh scoped GO"]
async fn capture_client_tcp_probe() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let peer: SocketAddr = std::env::var("AEGIS_WIRE_TCP_PEER")
        .expect("explicit lab peer")
        .parse()
        .expect("socket address");
    assert!(peer.ip().is_ipv4() && peer.ip().is_loopback() && peer.port() != 0);
    let name = std::env::var("AEGIS_WIRE_TCP_SNI").expect("explicit SNI context");
    assert!(matches!(
        name.as_str(),
        "127.0.0.1" | "aegis-profile-capture.invalid"
    ));
    let dir = tempfile::tempdir().expect("lab identity directory");
    let (mut settings, _server) = configs(dir.path(), "127.0.0.1:9");
    settings.relay.tls_backend = aegis_core::RelayTlsBackend::ChromeLikeExperimental;
    settings.relay.server_name = name.clone();
    let connector = explicit_outer_tls(&settings.relay).expect("production Chrome TLS factory");
    let socket = tokio::net::TcpStream::connect(peer)
        .await
        .expect("local receiver");
    let name = rustls::pki_types::ServerName::try_from(name).expect("lab name");
    let result =
        tokio::time::timeout(Duration::from_secs(3), connector.connect(name, socket)).await;
    // The blackhole sends no ServerHello, so it cannot authenticate any peer.
    assert!(
        result.is_err(),
        "the lab receiver must stay silent until timeout"
    );
}
