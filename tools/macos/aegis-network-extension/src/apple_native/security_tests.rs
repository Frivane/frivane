//! Authentication and cancellation tests against local peers.
use super::*;
use tokio::io::AsyncReadExt;

async fn reject_peer(dns_name: &str, trust_peer: bool, alpn: Option<&[u8]>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(if trust_peer {
            cert.cert.der().clone()
        } else {
            other.cert.der().clone()
        })
        .unwrap();
    let connector = NativeConnector::loopback(roots).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
    )
    .unwrap();
    config.alpn_protocols = alpn.into_iter().map(<[u8]>::to_vec).collect();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let _ = tokio_rustls::TlsAcceptor::from(Arc::new(config))
            .accept(tcp)
            .await;
    });
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        connector.open(
            endpoint,
            dns_name.to_owned().try_into().unwrap(),
            Protocol::Tls,
        ),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::InvalidData));
    server.await.unwrap();
}

#[tokio::test]
async fn untrusted_certificate_is_refused() {
    reject_peer("localhost", false, Some(b"h2")).await;
}
#[tokio::test]
async fn wrong_server_name_is_refused() {
    reject_peer("wrong.test", true, Some(b"h2")).await;
}
#[tokio::test]
async fn missing_alpn_is_refused() {
    reject_peer("localhost", true, None).await;
}

#[tokio::test]
async fn dropping_connect_cancels_the_tcp_socket() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let connector = NativeConnector::loopback(roots).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut open = Box::pin(connector.open(
            listener.local_addr().unwrap(),
            "localhost".try_into().unwrap(),
            Protocol::Tls,
        ));
        let (mut tcp, _) = tokio::select! {
            result = &mut open => panic!("passive server cannot authenticate: {}", result.is_ok()),
            tcp = listener.accept() => tcp.unwrap(),
        };
        let mut bytes = vec![0; 16384];
        assert!(tcp.read(&mut bytes).await.unwrap() > 0);
        drop(open);
        let read = tcp.read(&mut bytes).await;
        assert!(matches!(read, Ok(0) | Err(_)));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn legacy_preopened_socket_is_refused_without_a_second_dial() {
    use aegis_web_carrier::OuterTls;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let connector = NativeConnector::loopback(roots).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let result = connector
        .connect("localhost".try_into().unwrap(), tcp)
        .await;
    assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::Unsupported));
}

#[tokio::test]
async fn refused_tcp_keeps_its_transport_error_kind() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let connector = NativeConnector::loopback(roots).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    drop(listener);
    let error = connector
        .open(endpoint, "localhost".try_into().unwrap(), Protocol::Tls)
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
}
