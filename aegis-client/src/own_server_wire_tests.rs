//! Actual outer ClientHello observation and IP/CA authentication, no insecure verifier.
use crate::prepared_outer_tls::enrolled_outer_connector;
use crate::relay_endpoint_policy::transport_authority_for_host;
use aegis_core::{RelaySettings, RelayTlsBackend};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    RootCertStore,
};
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
fn site_material() -> (
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
    CertificateDer<'static>,
) {
    use rustls::pki_types::pem::PemObject;
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path().canonicalize().unwrap();
    aegis_server::own_server_wire::init(&directory, "127.0.0.1".parse().unwrap()).unwrap();
    let chain =
        CertificateDer::pem_slice_iter(&std::fs::read(directory.join("server.pem")).unwrap())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
    let key =
        PrivateKeyDer::from_pem_slice(&std::fs::read(directory.join("server-key.pem")).unwrap())
            .unwrap();
    let ca =
        CertificateDer::from_pem_slice(&std::fs::read(directory.join("ca.pem")).unwrap()).unwrap();
    (chain, key, ca)
}

#[cfg(not(unix))]
fn site_material() -> (
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
    CertificateDer<'static>,
) {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    (
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
        cert.cert.der().clone(),
    )
}

#[test]
fn own_server_mount_is_used_in_the_actual_held_h2_request_builder() {
    let path = "/bQw24_hU9GN7rk-hn5sj";
    let settings = RelaySettings {
        server_name: "192.0.2.1".into(),
        secure_grpc_path: Some(path.into()),
        ..Default::default()
    };
    let request = crate::prepared_outer_tls::h2_carrier_request_from_held(
        &settings,
        None,
        aegis_core::https_bridge::Purpose::Traffic,
    )
    .unwrap();
    assert_eq!(request.uri().path(), path);
    assert_eq!(request.uri().host(), Some("192.0.2.1"));
}

#[tokio::test]
async fn own_server_ip_clienthello_has_no_sni_and_still_checks_ip_and_ca() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for backend in [
        RelayTlsBackend::Rustls,
        RelayTlsBackend::ChromeLikeExperimental,
    ] {
        for (name, correct_ca, admitted) in [
            ("127.0.0.1", true, true),
            ("127.0.0.2", true, false),
            ("127.0.0.1", false, false),
        ] {
            let (chain, key, ca) = site_material();
            let mut tls = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .unwrap();
            tls.alpn_protocols = vec![b"h2".to_vec()];
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let serving = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let hello =
                    tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp)
                        .await
                        .unwrap();
                assert!(
                    hello.client_hello().server_name().is_none(),
                    "own-server ClientHello exposed a DNS SNI"
                );
                hello.into_stream(Arc::new(tls)).await.is_ok()
            });
            let mut roots = RootCertStore::empty();
            if correct_ca {
                roots.add(ca).unwrap();
            } else {
                roots
                    .add(
                        rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])
                            .unwrap()
                            .cert
                            .der()
                            .clone(),
                    )
                    .unwrap();
            }
            let settings = RelaySettings {
                server_name: name.into(),
                tls_backend: backend,
                ..Default::default()
            };
            let (connector, _) = enrolled_outer_connector(&settings, roots, true).unwrap();
            let authority = transport_authority_for_host(name, "server_name").unwrap();
            assert!(!authority.send_sni);
            let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
            let result = tokio::time::timeout(
                Duration::from_secs(5),
                connector.connect(authority.tls_server_name, tcp),
            )
            .await
            .unwrap();
            assert_eq!(
                result.is_ok(),
                admitted,
                "IP/CA verification changed for {backend:?}"
            );
            drop(result);
            let _ = tokio::time::timeout(Duration::from_secs(5), serving)
                .await
                .unwrap()
                .unwrap();
        }
    }
}
