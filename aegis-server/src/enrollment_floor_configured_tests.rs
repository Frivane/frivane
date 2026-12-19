//! The authority owner must pass its configured pair to the TLS constructor.
use super::*;
use aegis_core::secure_channel::{kx_floor::KxFloor, kx_floor_paths::FloorPaths};

#[tokio::test]
async fn floor_authority_prepared_config_checks_expiry_before_challenge() {
    let mut f = fixture();
    let now = registry::unix_now().unwrap();
    let document = f._dir.path().join("kx-floor.json");
    for valid in [false, true] {
        let floor = KxFloor::sign(
            &std::fs::read(&f.config.issuer.ca_cert).unwrap(),
            &std::fs::read(&f.config.issuer.ca_key).unwrap(),
            1,
            1,
            now - 60,
            if valid { now + 3600 } else { now - 1 },
            now - 2,
        )
        .unwrap();
        std::fs::write(&document, serde_json::to_vec(&floor).unwrap()).unwrap();
        f.config.kx_floor = Some(FloorPaths {
            document: document.clone(),
            state: f._dir.path().join("kx-state.json"),
        });
        let before = std::fs::read(&f.registry).unwrap();
        let prepared = Prepared::new(&f.config).unwrap();
        let mut config =
            rustls::ClientConfig::builder_with_provider(aegis_core::tls_provider::inner())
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
        assert_eq!(
            peer.unwrap()
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(accepted.is_ok(), valid);
        if let Err(error) = accepted {
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        }
        assert_eq!(std::fs::read(&f.registry).unwrap(), before);
    }
}
