//! The classical browser DTLS carrier must retain hybrid device TLS inside.
//! Exception rationale: docs/security/pq-channels.md.
use aegis_core::secure_channel::{Client, ClientSettings, Server, ServerSettings};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[path = "pq_dtls_capture.rs"]
mod capture;

fn hybrid(state: &rustls::CommonState) {
    assert_eq!(
        state.negotiated_key_exchange_group().map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
    assert_eq!(state.handshake_kind(), Some(rustls::HandshakeKind::Full));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_audit_real_webrtc_carries_hybrid_device_tls() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir().unwrap();
        let certified = rcgen::generate_simple_self_signed(vec!["carrier.test".into()]).unwrap();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, certified.cert.pem()).unwrap();
        std::fs::write(&key, certified.key_pair.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let client = Client::load(&ClientSettings {
            kx_floor: None,
            server_name: "carrier.test".into(),
            server_ca: cert.clone(),
            cert: cert.clone(),
            key: key.clone(),
        })
        .unwrap();
        let server = Server::load(&ServerSettings {
            kx_floor: None,
            cert: cert.clone(),
            key,
            client_ca: cert,
            allowed_client_sha256: vec![hex::encode(Sha256::digest(certified.cert.der()))],
            device_registry: None,
            admission: Default::default(),
            handshake_timeout_ms: 5000,
            idle_timeout_ms: 5000,
        })
        .unwrap();
        let (c, s, capture) = capture::pair().await;
        let (c, s) = tokio::join!(client.connect(c), server.accept(s));
        let (mut c, mut s) = (c.unwrap(), s.unwrap());
        hybrid(c.get_ref().1);
        hybrid(s.get_ref().1);
        c.write_all(b"hybrid over DTLS").await.unwrap();
        c.flush().await.unwrap();
        let mut bytes = [0; 16];
        s.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"hybrid over DTLS");
        assert_eq!(capture.server_key_exchange_groups(), vec![0x001d]);
        println!("real ICE/DTLS/SCTP: inner X25519MLKEM768 on both endpoints");
    })
    .await
    .expect("bounded WebRTC hybrid audit");
}
