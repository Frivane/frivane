use super::*;
use crate::ingress::{IngressBackend, IngressTransport, Socks5FallbackBackend};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

#[tokio::test]
async fn production_socks_start_refuses_missing_empty_invalid_and_ambiguous_auth() {
    let mut cfg = aegis_core::Settings::default().socks;
    cfg.listen = "192.0.2.1:1".parse().unwrap();
    for password in [None, Some("".into()), Some("p".repeat(256))] {
        cfg.auth_token = password;
        let error = Socks5FallbackBackend::bind_from_settings(&cfg)
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("SOCKS authentication required"));
    }
    cfg.auth_token = Some("valid".into());
    cfg.auth_file = Some("/absent/private-record.json".into());
    assert_eq!(
        Socks5FallbackBackend::bind_from_settings(&cfg)
            .await
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    cfg.auth_token = None;
    assert!(Socks5FallbackBackend::bind_from_settings(&cfg)
        .await
        .is_err());
}

#[tokio::test]
async fn production_socks_record_rejects_no_auth_wrong_password_and_accepts_valid() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("socks-auth.json");
    let auth = LocalSocksAuth::provision(&path).unwrap();
    let mut cfg = aegis_core::Settings::default().socks;
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.auth_file = Some(path);
    for supplied in [None, Some("wrong"), Some(auth.password())] {
        let backend = Socks5FallbackBackend::bind_from_settings(&cfg)
            .await
            .unwrap();
        let addr = backend.local_addr().unwrap();
        let server = tokio::spawn(async move { backend.accept().await });
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(&[5, 1, if supplied.is_some() { 2 } else { 0 }])
            .await
            .unwrap();
        let mut reply = [0; 2];
        if let Some(password) = supplied {
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [5, 2]);
            let mut frame = vec![1, auth.username().len() as u8];
            frame.extend_from_slice(auth.username().as_bytes());
            frame.push(password.len() as u8);
            frame.extend_from_slice(password.as_bytes());
            client.write_all(&frame).await.unwrap();
            if password == auth.password() {
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, [1, 0]);
                client
                    .write_all(&[5, 1, 0, 1, 192, 0, 2, 1, 1, 187])
                    .await
                    .unwrap();
                let intent = server.await.unwrap().unwrap();
                let IngressTransport::TcpConnect(mut tcp) = intent.transport else {
                    panic!("CONNECT required")
                };
                assert_eq!(tcp.target.host, "192.0.2.1");
                assert_eq!(tcp.target.port, 443);
                tcp.client.write_all(b"admitted").await.unwrap();
                let mut response = [0; 8];
                client.read_exact(&mut response).await.unwrap();
                assert_eq!(&response, b"admitted");
                continue;
            }
        }
        let mut closed = [0; 1];
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut closed))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(
            server.await.unwrap().is_err(),
            "must never reach tunnel admission"
        );
    }
}
