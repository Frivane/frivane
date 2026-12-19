//! Набор соседа по обычному носителю: внешний TLS (h2), поток gRPC, внутри
//! внутренний TLS с ключом сервера из списка устройств. Сосед проверяется по
//! своим внешнему и внутреннему центрам. Это тот же путь, которым приходит
//! устройство; новой открытой точки нет.
//!
//! Внешнее приветствие — то же подобие Chrome, что у устройств
//! (`chrome_outer_tls`, функция `chrome-like-tls`); без неё — rustls, только
//! для сборок без этой функции.
use super::settings::NeighborSettings;
use crate::h2_stream::H2Stream;
use crate::secure_channel::{self, grpc_io::GrpcIo, kx_floor::KxFloorGate};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;

pub type NeighborStream = tokio_rustls::client::TlsStream<GrpcIo<H2Stream>>;

/// Предел на весь набор: TCP, внешний TLS, h2 и внутренний TLS.
pub const DIAL_BUDGET: Duration = Duration::from_secs(10);

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// `inner`: настройки внутреннего TLS с ключом этого сервера и центром соседа.
pub async fn dial_neighbor(
    neighbor: &NeighborSettings,
    inner: Arc<rustls::ClientConfig>,
) -> io::Result<NeighborStream> {
    dial_with_floor(neighbor, inner, &KxFloorGate::default()).await
}

pub(crate) async fn dial_with_floor(
    neighbor: &NeighborSettings,
    inner: Arc<rustls::ClientConfig>,
    floor: &KxFloorGate,
) -> io::Result<NeighborStream> {
    tokio::time::timeout(DIAL_BUDGET, async {
        let tcp = TcpStream::connect(&neighbor.address).await?;
        dial_over(neighbor, inner, tcp, floor).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "neighbor dial budget"))?
}

/// Тот же набор поверх уже открытого TCP (например, со своим адресом
/// источника).
pub async fn dial_over(
    neighbor: &NeighborSettings,
    inner: Arc<rustls::ClientConfig>,
    tcp: TcpStream,
    floor: &KxFloorGate,
) -> io::Result<NeighborStream> {
    let inner_name = rustls::pki_types::ServerName::try_from(neighbor.inner_server_name.clone())
        .map_err(|_| invalid("invalid neighbor inner server name"))?;
    let outer_roots = secure_channel::load_trust_roots(&neighbor.outer_ca)?;
    let name = rustls::pki_types::ServerName::try_from(neighbor.outer_server_name.clone())
        .map_err(|_| invalid("invalid neighbor outer server name"))?;
    #[cfg(feature = "chrome-like-tls")]
    let outer =
        crate::chrome_outer_tls::ChromeOuterConnector::new(outer_roots, &[b"h2".to_vec()], None)
            .map_err(io::Error::other)?;
    #[cfg(not(feature = "chrome-like-tls"))]
    let outer = {
        let mut outer = rustls::ClientConfig::builder_with_provider(crate::tls_provider::inner())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid("outer TLS 1.3 unavailable"))?
            .with_root_certificates(outer_roots)
            .with_no_client_auth();
        outer.alpn_protocols = vec![b"h2".to_vec()];
        outer.resumption = rustls::client::Resumption::disabled();
        tokio_rustls::TlsConnector::from(Arc::new(outer))
    };
    tokio::time::timeout(DIAL_BUDGET, async {
        tcp.set_nodelay(true)?;
        let tls = outer.connect(name, tcp).await?;
        let (mut requests, connection) =
            h2::client::handshake(tls).await.map_err(io::Error::other)?;
        // Соединение h2 живёт, пока жив поток; задача кончается вместе с ним.
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = http::Request::builder()
            .method("POST")
            .uri(secure_channel::GRPC_PATH)
            .header("content-type", "application/grpc")
            .body(())
            .map_err(io::Error::other)?;
        let (response, send) = requests
            .send_request(request, false)
            .map_err(io::Error::other)?;
        let response = response.await.map_err(io::Error::other)?;
        if !response.status().is_success() {
            return Err(io::Error::other("neighbor carrier refused the stream"));
        }
        let stream = tokio_rustls::TlsConnector::from(inner)
            .connect(
                inner_name,
                GrpcIo::new(H2Stream::new(send, response.into_body())),
            )
            .await?;
        floor.check(stream.get_ref().1)?;
        Ok(stream)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "neighbor dial budget"))?
}
