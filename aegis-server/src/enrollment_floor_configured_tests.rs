//! The authority owner must pass its configured pair to the TLS constructor.
use super::*;
use aegis_core::secure_channel::{kx_floor::KxFloor, kx_floor_paths::FloorPaths};

#[tokio::test]
async fn floor_authority_prepared_config_rejects_classic_before_challenge() {
    let mut f = fixture();
    let now = registry::unix_now().unwrap();
    let document = f._dir.path().join("kx-floor.json");
    let floor = KxFloor::sign(
        &std::fs::read(&f.config.issuer.ca_cert).unwrap(),
        &std::fs::read(&f.config.issuer.ca_key).unwrap(),
        1,
        1,
        now - 60,
        now + 3600,
        now,
    )
    .unwrap();
    enrollment::write_private_new(&document, &serde_json::to_vec(&floor).unwrap()).unwrap();
    f.config.kx_floor = Some(FloorPaths {
        document,
        state: f._dir.path().join("kx-state.json"),
    });
    let before = std::fs::read(&f.registry).unwrap();
    let prepared = Prepared::new(&f.config).unwrap();
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(
            aegis_core::secure_channel::trust_roots_from_pem(f.ca_pem.as_bytes()).unwrap(),
        )
        .with_no_client_auth();
    config.alpn_protocols = vec![b"aegis-enroll/1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let (c, s) = tokio::io::duplex(128 * 1024);
    let (peer, accepted) = tokio::join!(
        connector.connect(
            rustls::pki_types::ServerName::try_from("enroll.test").unwrap(),
            c
        ),
        prepared.inner.accept(s),
    );
    assert!(peer.is_ok());
    assert!(
        accepted.is_err(),
        "configured authority floor must precede CSR session"
    );
    assert_eq!(std::fs::read(&f.registry).unwrap(), before);
}
