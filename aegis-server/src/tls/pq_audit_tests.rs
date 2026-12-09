//! Production Chrome connector against the production relay TLS loader.
//! Exceptions and profile admission: docs/security/pq-channels.md.
use super::hybrid_kx_tests::pki;
use aegis_core::chrome_outer_tls::ChromeOuterConnector;
use rustls::{HandshakeKind, NamedGroup};
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn pq_audit_outer_tcp_catalog_and_classical_peer_exception() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let pki = pki("relay.test");
        for classic in [false, true] {
            let mut config = super::load_server_config(&pki.relay_cert, &pki.relay_key).unwrap();
            if classic {
                // Negative compatibility control: same real server loader,
                // with only the classical group left on the peer.
                let mut provider = aegis_core::tls_provider::relay().as_ref().clone();
                provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
                let mut only_classic =
                    rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                        .with_protocol_versions(&[&rustls::version::TLS13])
                        .unwrap()
                        .with_no_client_auth()
                        .with_single_cert(pki.relay_chain.clone(), pki.relay_key_der())
                        .unwrap();
                only_classic.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                config = Arc::new(only_classic);
            }
            for alpn in [b"h2".as_slice(), b"http/1.1"] {
                let connector = ChromeOuterConnector::new_for_profile_selection(
                    pki.roots.clone(),
                    &[alpn.to_vec()],
                    None,
                    None,
                )
                .unwrap();
                let (c, s) = tokio::io::duplex(128 * 1024);
                let acceptor = tokio_rustls::TlsAcceptor::from(config.clone());
                let (client, server) = tokio::join!(
                    connector.connect("relay.test".try_into().unwrap(), c),
                    acceptor.accept(s)
                );
                let (mut client, mut server) = (client.unwrap(), server.unwrap());
                let expected = if classic {
                    NamedGroup::X25519
                } else {
                    NamedGroup::X25519MLKEM768
                };
                let state = server.get_ref().1;
                assert_eq!(
                    state.negotiated_key_exchange_group().map(|g| g.name()),
                    Some(expected)
                );
                assert_eq!(state.handshake_kind(), Some(HandshakeKind::Full));
                assert_eq!(client.negotiated_key_exchange_group(), Some(expected));
                assert_eq!(client.handshake_kind(), HandshakeKind::Full);
                assert_eq!(client.alpn_protocol(), Some(alpn));
                client.write_all(b"pq").await.unwrap();
                client.flush().await.unwrap();
                let mut bytes = [0; 2];
                server.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"pq");
                println!("production Chrome TCP {alpn:?}: {expected:?}");
            }
        }
    })
    .await
    .expect("bounded outer TCP audit");
}

#[test]
fn pq_audit_unshipped_edge_and_opera_are_refused_before_io() {
    let pki = pki("relay.test");
    for unknown in ["edge-stable", "opera-stable"] {
        assert!(
            ChromeOuterConnector::new_for_profile_selection(
                pki.roots.clone(),
                &[b"h2".to_vec()],
                None,
                Some(unknown),
            )
            .is_err(),
            "unmeasured {unknown} must not silently become Chrome"
        );
    }
}
