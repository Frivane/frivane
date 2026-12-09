//! The NE private broker connector must negotiate hybrid TLS on both peers.
use super::*;

#[tokio::test]
async fn broker_tls_ne_connector_negotiates_hybrid() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let cert = rcgen::generate_simple_self_signed(vec!["broker.test".into()]).unwrap();
        let ca = cert.cert.pem().into_bytes();
        let connector = connector(&ca).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(aegis_core::tls_provider::relay())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = async {
            let tcp = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            connector
                .connect("broker.test".try_into().unwrap(), tcp)
                .await
                .unwrap()
        };
        let server = async {
            let (tcp, _) = listener.accept().await.unwrap();
            acceptor.accept(tcp).await.unwrap()
        };
        let (client, server) = tokio::join!(client, server);
        eprintln!(
            "private broker groups: client={:?}, server={:?}",
            client
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            server
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name())
        );
        crate::pq_audit_tests::hybrid(client.get_ref().1);
        crate::pq_audit_tests::hybrid(server.get_ref().1);
    })
    .await
    .unwrap();
}
