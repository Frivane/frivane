use super::*;
use base64::Engine;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn bounded_bios_accept_real_ech_and_preserve_backpressure_and_reverse_fin() {
    tokio::time::timeout(Duration::from_secs(10), exercise())
        .await
        .unwrap();
}

async fn exercise() {
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["inner.test".into()]).unwrap();
    let cert_path = dir.path().join("tls.pem");
    let key_path = dir.path().join("tls.key");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    aegis_core::secret_file::write_private_new(&key_path, cert.key_pair.serialize_pem().as_bytes())
        .unwrap();
    let public = public_certificate();
    let public_cert = dir.path().join("public.pem");
    let public_key = dir.path().join("public.key");
    std::fs::write(&public_cert, public.cert.pem()).unwrap();
    aegis_core::secret_file::write_private_new(
        &public_key,
        public.key_pair.serialize_pem().as_bytes(),
    )
    .unwrap();
    let pin = issue(&dir.path().join("ech.json"), "cover.test").unwrap();
    let server = Acceptor::new(
        &cert_path,
        &key_path,
        &public_cert,
        &public_key,
        &dir.path().join("ech.json"),
        "cover.test",
    )
    .unwrap();
    let config = rustls::client::EchConfig::new(
        rustls::pki_types::EchConfigListBytes::from(
            base64::engine::general_purpose::STANDARD
                .decode(pin)
                .unwrap(),
        ),
        rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
    )
    .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(aegis_core::tls_provider::relay())
        .with_ech(rustls::client::EchMode::Enable(config))
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let (a, b) = tokio::io::duplex(128);
    let client = tokio::spawn(async move {
        let mut tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
            .connect("inner.test".try_into().unwrap(), a)
            .await
            .unwrap();
        assert_eq!(
            tls.get_ref().1.ech_status(),
            rustls::client::EchStatus::Accepted
        );
        tls.write_all(&vec![0x5a; 128 * 1024]).await.unwrap();
        tls.shutdown().await.unwrap();
        let mut response = Vec::new();
        tls.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, vec![0x3c; 128 * 1024]);
    });
    let mut tls = server.accept(b).await.unwrap();
    assert!(tls.ech_accepted());
    assert_eq!(tls.alpn_protocol(), Some(b"h2".as_slice()));
    let mut request = Vec::new();
    tls.read_to_end(&mut request).await.unwrap();
    assert_eq!(request, vec![0x5a; 128 * 1024]);
    tls.write_all(&vec![0x3c; 128 * 1024]).await.unwrap();
    tls.shutdown().await.unwrap();
    client.await.unwrap();
}

fn public_certificate() -> rcgen::CertifiedKey {
    let mut params = rcgen::CertificateParams::new(vec!["cover.test".into()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    rcgen::CertifiedKey { cert, key_pair }
}
