//! The actual forwarding client and enrollment-authority server configs.
use super::*;
use crate::tls::hybrid_kx_tests::pki;
use rustls::{CommonState, HandshakeKind, NamedGroup};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn hybrid(state: &CommonState) {
    assert_eq!(
        state.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(state.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(state.alpn_protocol(), Some(b"h2".as_slice()));
}

#[tokio::test]
async fn pq_audit_enrollment_forwarder_and_authority_outer_tls() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let pki = pki("authority.test");
        let forwarder = Forwarder::load(&EnrollmentForwardSettings {
            authority_address: "127.0.0.1:9".parse().unwrap(),
            server_name: "authority.test".into(),
            ca: pki.ca.clone(),
            max_concurrent: 4,
        })
        .unwrap();
        for bridge in [false, true] {
            let server = crate::enrollment_service::authority_outer_config(
                pki.relay_chain.clone(),
                pki.relay_key_der(),
                bridge,
            )
            .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
            let (c, s) = tokio::io::duplex(128 * 1024);
            let (c, s) = tokio::join!(
                forwarder
                    .connector
                    .connect(forwarder.server_name.clone(), c),
                acceptor.accept(s)
            );
            let (mut c, mut s) = (c.unwrap(), s.unwrap());
            hybrid(c.get_ref().1);
            hybrid(s.get_ref().1);
            c.write_all(b"opaque enrollment").await.unwrap();
            c.flush().await.unwrap();
            let mut bytes = [0; 17];
            s.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"opaque enrollment");
        }
    })
    .await
    .expect("bounded forwarding KX audit");
}
