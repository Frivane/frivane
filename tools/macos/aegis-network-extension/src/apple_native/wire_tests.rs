//! Capture the actual bridge on loopback. Certificate verification is never
//! disabled: the passive capture server stops before sending ServerHello.
use super::{NativeConnector, Protocol};
use std::time::Duration;
use tokio::io::AsyncReadExt;

fn connector() -> NativeConnector {
    let cert = rcgen::generate_simple_self_signed(vec!["fixture.test".into()]).unwrap();
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    NativeConnector::loopback(roots).unwrap()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
async fn capture_native_tls_clienthello() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let connector = connector();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut open = Box::pin(connector.open(
            listener.local_addr().unwrap(),
            "fixture.test".try_into().unwrap(),
            Protocol::Tls,
        ));
        let (mut tcp, _) = tokio::select! {
            result = &mut open => panic!("passive server cannot authenticate: {}", result.is_ok()),
            tcp = listener.accept() => tcp.unwrap(),
        };
        let mut header = [0; 5];
        tcp.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], 22);
        let size = usize::from(u16::from_be_bytes([header[3], header[4]]));
        assert!((64..=16384).contains(&size));
        let mut bytes = vec![0; size + 5];
        bytes[..5].copy_from_slice(&header);
        tcp.read_exact(&mut bytes[5..]).await.unwrap();
        assert_eq!(bytes[5], 1);
        println!("\nNATIVE_TLS_HEX={}", hex(&bytes));
        // Drop the pending open future: cancellation must close the raw socket.
        drop(open);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn capture_native_quic_initial() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let connector = connector();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut open = Box::pin(connector.open(
            socket.local_addr().unwrap(),
            "fixture.test".try_into().unwrap(),
            Protocol::Quic,
        ));
        let mut bytes = vec![0; 65536];
        let (size, _) = tokio::select! {
            result = &mut open => panic!("passive server cannot authenticate: {}", result.is_ok()),
            packet = socket.recv_from(&mut bytes) => packet.unwrap(),
        };
        assert!(size >= 1200);
        assert_eq!(bytes[0] & 0xc0, 0xc0);
        println!("\nNATIVE_QUIC_HEX={}", hex(&bytes[..size]));
        // Capture any second Initial carrying the remainder of CRYPTO.
        for _ in 0..3 {
            match tokio::time::timeout(Duration::from_millis(100), socket.recv_from(&mut bytes))
                .await
            {
                Ok(Ok((size, _))) => println!("\nNATIVE_QUIC_HEX={}", hex(&bytes[..size])),
                _ => break,
            }
        }
        drop(open);
    })
    .await
    .unwrap();
}
