//! Relay → LiveKit first-flight regression tests. No public network or tokens.
use super::*;
use std::sync::Arc;

// Exactly the release stand's family normalization; no alternative matcher.
#[allow(dead_code)]
#[path = "../../tools/measure/src/client_hello_family.rs"]
mod client_hello_family;
use client_hello_family::{ClientHelloFamily, Transport};

const CHROME_157_SNI: &str =
    include_str!("../../aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos-sni.hex");

fn websocket_reference() -> ClientHelloFamily {
    let mut reference = None;
    for line in CHROME_157_SNI
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
    {
        let bytes = hex::decode(line.trim()).unwrap();
        let mut family = ClientHelloFamily::from_handshake(&bytes, Transport::Tcp).unwrap();
        assert_eq!(family.ja4, "t13d1518h2_8daaf6152771_4980c97edce0");
        assert_eq!(family.alpn, ["h2", "http/1.1"]);
        assert_eq!(family.application_settings, ["h2"]);
        // The checked-in capture is HTTPS/h2. WSS uses the same Chrome
        // profile with http/1.1 alone and consequently no ALPS (17613).
        // These are the ONLY adaptations; every other stable field matches.
        family.ja4 = "t13d1517h1_8daaf6152771_2295c334e001".into();
        family.alpn = vec!["http/1.1".into()];
        family.application_settings.clear();
        assert!(family.extensions.contains(&17613));
        family.extensions.retain(|extension| *extension != 17613);
        if let Some(first) = &reference {
            assert_eq!(&family, first, "all fixture records are one family");
        } else {
            reference = Some(family);
        }
    }
    reference.expect("nonempty Chrome DNS fixture")
}

async fn first_record<F, T, E>(connect: impl FnOnce(tokio::io::DuplexStream) -> F) -> Vec<u8>
where
    F: std::future::Future<Output = Result<T, E>>,
{
    tokio::time::timeout(TLS_DEADLINE, async {
        let (client_io, mut peer) = tokio::io::duplex(64 * 1024);
        let capture = async move {
            let mut header = [0; 5];
            peer.read_exact(&mut header).await.unwrap();
            assert_eq!(header[0], 22, "TLS is the first byte, never a bearer");
            let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
            let mut record = header.to_vec();
            record.resize(5 + length, 0);
            peer.read_exact(&mut record[5..]).await.unwrap();
            record
        };
        let (record, result) = tokio::join!(capture, connect(client_io));
        assert!(result.is_err(), "a capture peer never authenticates");
        record
    })
    .await
    .expect("ClientHello capture deadline")
}

#[tokio::test]
async fn relay_livekit_clienthello_matches_chrome_websocket_profile() {
    let (_dir, input) = super::tests::fixture();
    let bootstrap = input.load().unwrap();
    let reference = websocket_reference();
    for _ in 0..4 {
        let record = first_record(|io| bootstrap.verify_wss_tls(io)).await;
        let family = ClientHelloFamily::from_handshake(&record, Transport::Tcp).unwrap();
        assert_eq!(family.alpn, ["http/1.1"]);
        assert!(family.application_settings.is_empty());
        assert!(
            family.diff(&reference).is_empty(),
            "relay → LiveKit is not the Chrome WSS family: {:?}\n{family:?}",
            family.diff(&reference)
        );
        assert_eq!(family.extensions, reference.extensions);
    }
}

#[tokio::test]
async fn plain_rustls_clienthello_does_not_pass_the_chrome_reference() {
    // Negative control: the previous production configuration must not pass.
    let (_dir, input) = super::tests::fixture();
    let record = plain_rustls_first_record(&input).await;
    let family = ClientHelloFamily::from_handshake(&record, Transport::Tcp).unwrap();
    let reference = websocket_reference();
    assert_eq!(family.alpn, reference.alpn, "ALPN alone is not enough");
    assert_ne!(family.extensions, reference.extensions);
    assert!(!family.diff(&reference).is_empty());
}

async fn plain_rustls_first_record(input: &SfuBootstrapSettings) -> Vec<u8> {
    let root = CertificateDer::from(std::fs::read(&input.tls_root_der_file).unwrap());
    let mut roots = RootCertStore::empty();
    roots.add(root).unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(aegis_core::tls_provider::relay())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = ServerName::try_from(input.tls_name.clone()).unwrap();
    first_record(|io| connector.connect(name, io)).await
}
