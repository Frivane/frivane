use super::*;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};

// A hostile observer forwards TLS records but has neither endpoint's keys.
async fn observe_records(
    mut source: impl tokio::io::AsyncRead + Unpin,
    mut destination: impl tokio::io::AsyncWrite + Unpin,
    captured: Arc<Mutex<Vec<u8>>>,
    corrupt: Arc<AtomicBool>,
) -> std::io::Result<()> {
    loop {
        let mut header = [0; 5];
        if source.read_exact(&mut header).await.is_err() {
            return Ok(());
        }
        let size = u16::from_be_bytes([header[3], header[4]]) as usize;
        let mut record = vec![0; size];
        source.read_exact(&mut record).await?;
        {
            let mut bytes = captured.lock().unwrap();
            assert!(bytes.len() + 5 + size <= 1024 * 1024);
            bytes.extend_from_slice(&header);
            bytes.extend_from_slice(&record);
        }
        if header[0] == 23 && corrupt.load(Ordering::Acquire) && !record.is_empty() {
            record[size - 1] ^= 1;
        }
        destination.write_all(&header).await?;
        destination.write_all(&record).await?;
    }
}

#[tokio::test]
async fn first_hop_ciphertext_hides_payload_and_modification_breaks_tls() {
    let exit = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let exit_address = exit.local_addr().unwrap();
    let observer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let corrupt = Arc::new(AtomicBool::new(false));
    let (entry, forward) = forwarder(observer.local_addr().unwrap(), Limits::default()).await;
    let observing = {
        let (captured, corrupt) = (captured.clone(), corrupt.clone());
        tokio::spawn(async move {
            let (incoming, _) = observer.accept().await.unwrap();
            let outgoing = TcpStream::connect(exit_address).await.unwrap();
            let (left_read, left_write) = incoming.into_split();
            let (right_read, right_write) = outgoing.into_split();
            tokio::select! {
                _ = observe_records(left_read, right_write, captured.clone(), Arc::new(AtomicBool::new(false))) => {},
                _ = observe_records(right_read, left_write, captured, corrupt) => {},
            }
        })
    };
    let (server_config, client_config) = tls_configs();
    let server = tokio::spawn(async move {
        let (socket, _) = exit.accept().await.unwrap();
        let mut tls = tokio_rustls::TlsAcceptor::from(server_config)
            .accept(socket)
            .await
            .unwrap();
        assert_eq!(
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768),
            "first-hop must preserve the end-to-end hybrid handshake"
        );
        let mut request = [0; 36];
        tls.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"private-application-payload-7e54bf19");
        tls.write_all(b"authenticated").await.unwrap();
        let mut next = [0; 1];
        tls.read_exact(&mut next).await.unwrap();
        let _ = tls.write_all(b"modified by observer").await;
    });
    let socket = TcpStream::connect(entry).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(client_config)
        .connect("exit.example.invalid".try_into().unwrap(), socket)
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
    tls.write_all(b"private-application-payload-7e54bf19")
        .await
        .unwrap();
    let mut reply = [0; 13];
    tls.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"authenticated");
    assert!(!captured
        .lock()
        .unwrap()
        .windows(36)
        .any(|window| window == b"private-application-payload-7e54bf19"));
    corrupt.store(true, Ordering::Release);
    tls.write_all(b"x").await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(3), tls.read(&mut reply))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    drop(tls);
    server.await.unwrap();
    observing.abort();
    forward.abort();
}

#[tokio::test]
async fn first_hop_cannot_substitute_a_certificate_even_with_the_same_name() {
    let impostor = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (fake_config, _) = tls_configs();
    let (_, trusted_config) = tls_configs();
    let (entry, forward) = forwarder(impostor.local_addr().unwrap(), Limits::default()).await;
    let server = tokio::spawn(async move {
        let (socket, _) = impostor.accept().await.unwrap();
        assert!(tokio_rustls::TlsAcceptor::from(fake_config)
            .accept(socket)
            .await
            .is_err());
    });
    let socket = TcpStream::connect(entry).await.unwrap();
    assert!(tokio_rustls::TlsConnector::from(trusted_config)
        .connect("exit.example.invalid".try_into().unwrap(), socket)
        .await
        .is_err());
    server.await.unwrap();
    forward.abort();
}
