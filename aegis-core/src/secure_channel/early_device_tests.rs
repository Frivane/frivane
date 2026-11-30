//! Raw rustls accept must reject current-device denial, not only post-TLS lease.
use super::*;

async fn raw_handshake(server: &Server, client: &Client) -> bool {
    let (server_io, client_io) = tokio::io::duplex(16384);
    let accept = tokio_rustls::TlsAcceptor::from(server.config.clone());
    tokio::time::timeout(Duration::from_secs(3), async {
        let (server, _) = tokio::join!(accept.accept(server_io), client.connect(client_io));
        server.is_ok()
    })
    .await
    .expect("bounded TLS fixture")
}

#[tokio::test]
async fn ownserver_sfu_early_tls_rejects_ca_valid_but_unlisted_device() {
    let mut f = super::tests::fixture();
    f.server.allowed_client_sha256 = vec!["99".repeat(32)];
    let server = Server::load(&f.server).unwrap();
    let client = Client::load(&f.client).unwrap();
    assert!(!raw_handshake(&server, &client).await);
}

#[tokio::test]
async fn ownserver_sfu_early_tls_rejects_revoked_device_before_post_handshake_lease() {
    let mut f = super::tests::fixture();
    let fingerprint = f.server.allowed_client_sha256[0].clone();
    let path = f._dir.path().join("registry.json");
    let now = registry::unix_now().unwrap();
    let mut snapshot = registry::DeviceRegistry::new(now, 900).unwrap();
    snapshot.devices.push(registry::DeviceRecord {
        device_id: "revoked".into(),
        certificate_sha256: fingerprint,
        not_after_unix_secs: now + 3600,
        revoked: true,
    });
    registry::publish_snapshot(&path, &snapshot).unwrap();
    f.server.allowed_client_sha256.clear();
    f.server.device_registry = Some(path);
    let server = Server::load(&f.server).unwrap();
    let _watcher = server.start_registry_watcher().unwrap();
    let client = Client::load(&f.client).unwrap();
    assert!(!raw_handshake(&server, &client).await);
}

#[tokio::test]
async fn ownserver_sfu_early_tls_still_requires_valid_ca_and_allows_current_pin() {
    let f = super::tests::fixture();
    let server = Server::load(&f.server).unwrap();
    let client = Client::load(&f.client).unwrap();
    assert!(raw_handshake(&server, &client).await);
    let mut foreign = super::tests::fixture();
    foreign.client.server_ca = f.client.server_ca.clone();
    let mut settings = f.server.clone();
    settings.allowed_client_sha256 = foreign.server.allowed_client_sha256.clone();
    let server = Server::load(&settings).unwrap();
    let foreign_client = Client::load(&foreign.client).unwrap();
    assert!(!raw_handshake(&server, &foreign_client).await);
}

#[tokio::test]
async fn ownserver_sfu_policy_unavailable_refuses_tls_without_bad_credential_charge() {
    let mut f = super::tests::fixture();
    let path = f._dir.path().join("registry.json");
    let now = registry::unix_now().unwrap();
    let mut snapshot = registry::DeviceRegistry::new(now, 900).unwrap();
    snapshot.devices.push(registry::DeviceRecord {
        device_id: "current".into(),
        certificate_sha256: f.server.allowed_client_sha256[0].clone(),
        not_after_unix_secs: now + 3600,
        revoked: false,
    });
    registry::publish_snapshot(&path, &snapshot).unwrap();
    f.server.allowed_client_sha256.clear();
    f.server.device_registry = Some(path);
    let server = Server::load(&f.server).unwrap(); // deliberately no watcher owner
    let client = Client::load(&f.client).unwrap();
    let (c, s) = tokio::io::duplex(16384);
    let (_, accepted) = tokio::join!(client.connect(c), server.accept_with_lease(s));
    let error = accepted.err().expect("unowned policy cannot complete TLS");
    assert!(AuthenticationFailure::from_io(&error).is_none());
}
