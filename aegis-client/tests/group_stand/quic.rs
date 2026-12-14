//! Enrolled QUIC of a device on the stand: outer QUIC with the device's
//! self-signed key, H3 CONNECT to the fixed authority, the stream bridged to
//! a duplex for the inner TLS.
use super::*;
use bytes::{Buf, Bytes};
use std::io;

/// Why an enrolled QUIC attempt ended before the inner TLS.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum QuicRefusal {
    /// The outer handshake ended with the `certificate_revoked` alert.
    Revoked,
    /// The server answered the CONNECT with a page, not the carrier.
    Page(u16),
    /// The server closed the connection before or right after that page.
    Closed,
}

impl std::fmt::Display for QuicRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for QuicRefusal {}

pub(super) fn refusal(error: &anyhow::Error) -> Option<&QuicRefusal> {
    error.chain().find_map(|cause| cause.downcast_ref())
}

/// TLS alert 44 inside a QUIC CONNECTION_CLOSE (RFC 9001, 4.8).
const CERTIFICATE_REVOKED: u8 = 44;

pub(super) async fn dial(
    device: Option<&Device>,
    node: &NeighborSettings,
) -> Result<tokio::io::DuplexStream> {
    let roots = secure_channel::load_trust_roots(&node.outer_ca)?;
    let builder = rustls::ClientConfig::builder_with_provider(aegis_core::tls_provider::relay())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots);
    let mut tls = match device {
        Some(device) => builder.with_client_auth_cert(
            vec![device.cert.clone()],
            PrivateKeyDer::Pkcs8(device.key.serialize_der().into()),
        )?,
        None => builder.with_no_client_auth(),
    };
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls)?,
    ));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(config);
    let address: SocketAddr = node.address.parse()?;
    let conn = match tokio::time::timeout(
        Duration::from_secs(5),
        endpoint.connect(address, &node.outer_server_name)?,
    )
    .await?
    {
        Ok(conn) => conn,
        Err(quinn::ConnectionError::ConnectionClosed(close))
            if close.error_code == quinn::TransportErrorCode::crypto(CERTIFICATE_REVOKED) =>
        {
            return Err(QuicRefusal::Revoked.into());
        }
        Err(error) => return Err(error.into()),
    };
    // TLS 1.3: the client is connected before the server has checked its
    // certificate, so the server's verdict arrives as a close afterwards.
    let closed = |conn: &quinn::Connection| -> anyhow::Error {
        match conn.close_reason() {
            Some(quinn::ConnectionError::ConnectionClosed(close))
                if close.error_code == quinn::TransportErrorCode::crypto(CERTIFICATE_REVOKED) =>
            {
                QuicRefusal::Revoked.into()
            }
            _ => QuicRefusal::Closed.into(),
        }
    };
    let (mut driver, mut requests) = h3::client::builder()
        .enable_extended_connect(true)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(|_| closed(&conn))?;
    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!(
            "https://{}",
            aegis_core::carrier_program::SECURE_QUIC_AUTHORITY
        ))
        .body(())?;
    let mut stream = requests
        .send_request(request)
        .await
        .map_err(|_| closed(&conn))?;
    let response = stream.recv_response().await.map_err(|_| closed(&conn))?;
    if response.status() != http::StatusCode::OK {
        return Err(QuicRefusal::Page(response.status().as_u16()).into());
    }
    let (app, wire) = tokio::io::duplex(64 * 1024);
    let (mut wire_rx, mut wire_tx) = tokio::io::split(wire);
    let (mut send, mut recv) = stream.split();
    tokio::spawn(async move {
        // Keeps the endpoint, the connection and the request side alive.
        let _hold = (endpoint, conn, requests);
        let up = async {
            let mut buf = vec![0; 16 * 1024];
            loop {
                let n = wire_rx.read(&mut buf).await?;
                if n == 0 {
                    send.finish().await.map_err(io::Error::other)?;
                    return io::Result::Ok(());
                }
                send.send_data(Bytes::copy_from_slice(&buf[..n]))
                    .await
                    .map_err(io::Error::other)?;
            }
        };
        let down = async {
            while let Some(mut chunk) = recv.recv_data().await.map_err(io::Error::other)? {
                while chunk.has_remaining() {
                    let part = chunk.chunk().to_vec();
                    chunk.advance(part.len());
                    wire_tx.write_all(&part).await?;
                }
            }
            wire_tx.shutdown().await
        };
        let close = std::future::poll_fn(|cx| driver.poll_close(cx));
        tokio::select! {
            _ = async { let _ = tokio::join!(up, down); } => {}
            _ = close => {}
        }
    });
    Ok(app)
}

/// A foreign QUIC server at `address`: its own self-signed certificate.
/// Returns the number of handshakes it saw.
pub(super) async fn foreign_endpoint(address: SocketAddr) -> Result<Arc<Mutex<usize>>> {
    let cert = rcgen::generate_simple_self_signed(vec!["foreign.test".to_string()])?;
    let mut tls = rustls::ServerConfig::builder_with_provider(aegis_core::tls_provider::relay())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into()),
        )?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls)?,
    ));
    let endpoint = quinn::Endpoint::server(config, address)?;
    let seen = Arc::new(Mutex::new(0));
    let count = seen.clone();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            *count.lock().unwrap() += 1;
            let _ = incoming.await;
        }
    });
    Ok(seen)
}
