//! Datagram boundaries carried inside the authenticated TLS stream. There is
//! no independent cipher, nonce, replay window or unauthenticated clear header.
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_PAYLOAD: usize = 65_507;

pub async fn write<S: AsyncWrite + Unpin>(stream: &mut S, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "secure datagram too large",
        ));
    }
    stream.write_u16(payload.len() as u16).await?;
    stream.write_all(payload).await?;
    stream.flush().await
}

/// Cancel only when discarding the entire stream, not between datagrams: a
/// partially read frame cannot be restarted. Empty datagrams remain distinct
/// from a clean EOF before the next frame; truncated prefixes/payloads fail.
pub async fn read<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Option<Vec<u8>>> {
    // read_u8 synthesizes UnexpectedEof on a clean zero-byte read, making it
    // indistinguishable from an authenticated carrier/worker's terminal error.
    // Preserve all upstream errors; only real EOF is a clean frame boundary.
    let mut first = [0; 1];
    if stream.read(&mut first).await? == 0 {
        return Ok(None);
    }
    let length = u16::from_be_bytes([first[0], stream.read_u8().await?]) as usize;
    if length > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "secure datagram too large",
        ));
    }
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Refused(io::ErrorKind);
    impl AsyncRead for Refused {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Err(io::Error::new(self.0, "authenticated worker refusal")))
        }
    }

    #[tokio::test]
    async fn authenticated_worker_refusal_at_datagram_boundary_is_not_clean_eof() {
        for kind in [
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::InvalidData,
            io::ErrorKind::TimedOut,
            io::ErrorKind::ConnectionReset,
        ] {
            let error = read(&mut Refused(kind)).await.unwrap_err();
            assert_eq!(error.kind(), kind);
            assert_eq!(error.to_string(), "authenticated worker refusal");
        }
        // Only an actual zero-byte read is a clean frame boundary. It remains
        // distinct from both an upstream refusal and a valid empty datagram.
        assert_eq!(read(&mut &b""[..]).await.unwrap(), None);
        assert_eq!(read(&mut &b"\x00\x00"[..]).await.unwrap(), Some(vec![]));
    }

    #[tokio::test]
    async fn preserves_fragmented_empty_and_multiple_datagram_boundaries() {
        let (mut tx, mut rx) = tokio::io::duplex(3);
        let sender = tokio::spawn(async move {
            write(&mut tx, b"").await.unwrap();
            write(&mut tx, b"first datagram").await.unwrap();
            write(&mut tx, b"second").await.unwrap();
            write(&mut tx, &vec![0x5c; 60_000]).await.unwrap();
        });
        assert_eq!(read(&mut rx).await.unwrap(), Some(vec![]));
        assert_eq!(
            read(&mut rx).await.unwrap().as_deref(),
            Some(b"first datagram".as_slice())
        );
        assert_eq!(
            read(&mut rx).await.unwrap().as_deref(),
            Some(b"second".as_slice())
        );
        assert_eq!(read(&mut rx).await.unwrap().unwrap(), vec![0x5c; 60_000]);
        assert!(read(&mut rx).await.unwrap().is_none());
        sender.await.unwrap();
    }

    /// The secure carriers send UDP over device TLS. Their clean end is TLS
    /// close_notify, which tokio-rustls reports as a zero-byte read. A stream
    /// whose transport ends at a frame boundary without close_notify (an H2
    /// END_STREAM or TCP FIN with no TLS terminator) is a truncation:
    /// tokio-rustls returns UnexpectedEof and `read` keeps it an error. Only
    /// the authenticated end is a clean boundary.
    #[tokio::test]
    async fn tls_end_without_close_notify_is_a_truncation_not_a_clean_boundary() {
        use std::sync::Arc;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let certified = rcgen::generate_simple_self_signed(vec!["relay.test".into()]).unwrap();
        let cert = certified.cert.der().clone();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.into())
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        for close_notify in [true, false] {
            let (client_io, server_io) = tokio::io::duplex(4096);
            let acceptor = acceptor.clone();
            let peer = tokio::spawn(async move {
                let mut tls = acceptor.accept(server_io).await.unwrap();
                write(&mut tls, b"last").await.unwrap();
                if close_notify {
                    tls.shutdown().await.unwrap();
                } else {
                    // The frame is out; the transport ends with no TLS alert.
                    tls.flush().await.unwrap();
                    let (mut transport, _) = tls.into_inner();
                    transport.shutdown().await.unwrap();
                }
            });
            let name = rustls::pki_types::ServerName::try_from("relay.test").unwrap();
            let mut tls = connector.connect(name, client_io).await.unwrap();
            assert_eq!(
                read(&mut tls).await.unwrap().as_deref(),
                Some(b"last".as_slice())
            );
            let end = read(&mut tls).await;
            if close_notify {
                assert!(end.unwrap().is_none(), "close_notify is the clean end");
            } else {
                let error = end.expect_err("an end without close_notify is not clean");
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            }
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn rejects_truncation_and_oversized_prefix_before_allocation() {
        for bytes in [&b"\x00"[..], &b"\x00\x03a"[..], &b"\xff\xff"[..]] {
            assert!(read(&mut &*bytes).await.is_err());
        }
        let mut sink = Vec::new();
        assert!(write(&mut sink, &vec![0; MAX_PAYLOAD + 1]).await.is_err());
        assert!(sink.is_empty());
    }
}
