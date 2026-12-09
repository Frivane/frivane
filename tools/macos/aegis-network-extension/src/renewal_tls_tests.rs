use super::*;
use aegis_core::secure_channel::kx_floor::KxFloor;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};

#[tokio::test]
async fn renewal_exchange_r2_configured_floor_refuses_classic_before_challenge() {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = params.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let leaf = CertificateParams::new(vec!["inner.test".into()])
        .unwrap()
        .signed_by(&key, &ca, &ca_key)
        .unwrap();
    let mut classic = rustls::crypto::ring::default_provider();
    classic.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(classic))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    server.alpn_protocols = vec![ENROLLMENT_ALPN.to_vec()];
    server.send_tls13_tickets = 0;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let dir = std::env::temp_dir().join(format!(
        "pq-floor-renewal-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("floor.json");
    let now = aegis_core::secure_channel::registry::unix_now().unwrap();
    let floor = KxFloor::sign(
        ca.pem().as_bytes(),
        ca_key.serialize_pem().as_bytes(),
        1,
        1,
        now - 60,
        now + 3600,
        now,
    )
    .unwrap();
    std::fs::write(&path, serde_json::to_vec(&floor).unwrap()).unwrap();
    // Both product paths use this connector before their first read. The
    // peer sends no challenge: admission must finish without waiting for it.
    for _ in ["renewal", "host enrollment"] {
        let client = Client::new(
            ca.pem().as_bytes(),
            ca.pem().as_bytes(),
            ServerName::try_from("inner.test").unwrap(),
        )
        .unwrap()
        .with_floor_path(path.clone());
        let (c, s) = tokio::io::duplex(128 * 1024);
        let (result, peer) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(client.connect(c), acceptor.accept(s))
        })
        .await
        .unwrap();
        assert!(peer.is_ok(), "TLS itself may negotiate X25519");
        assert!(
            result.is_err(),
            "configured floor must refuse before challenge read"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}
