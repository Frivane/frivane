//! Device side of the stand: the ordinary carrier, the fleet opener with the
//! client's foreign-server rule, and a foreign server that records bytes.
use super::*;

/// Inner TLS of a device: its self-signed key, the server's inner CA.
pub(super) fn inner_config(
    device: &Device,
    node: &NeighborSettings,
) -> Result<Arc<rustls::ClientConfig>> {
    let roots = secure_channel::load_trust_roots(&node.inner_ca)?;
    let mut config = rustls::ClientConfig::builder_with_provider(aegis_core::tls_provider::inner())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![device.cert.clone()],
            PrivateKeyDer::Pkcs8(device.key.serialize_der().into()),
        )?;
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}

pub(super) trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

/// One authenticated flow to the echo target through `node`.
pub(super) struct Flow {
    inner: Box<dyn Io>,
}

impl Flow {
    pub(super) async fn open(
        device: &Device,
        node: &NeighborSettings,
        target: u16,
    ) -> anyhow::Result<Self> {
        let inner = dial_neighbor(node, inner_config(device, node)?)
            .await
            .context("ordinary carrier")?;
        Self::over(Box::new(inner), "127.0.0.1", target).await
    }

    /// A flow to `host:port` instead of the stand's loopback echo.
    pub(super) async fn open_to(
        device: &Device,
        node: &NeighborSettings,
        host: &str,
        port: u16,
    ) -> anyhow::Result<Self> {
        let inner = dial_neighbor(node, inner_config(device, node)?)
            .await
            .context("ordinary carrier")?;
        Self::over(Box::new(inner), host, port).await
    }

    /// The same flow over the enrolled QUIC carrier (H3 CONNECT).
    pub(super) async fn open_quic(
        device: Option<&Device>,
        node: &NeighborSettings,
        target: u16,
    ) -> anyhow::Result<Self> {
        let carrier = super::quic::dial(device, node).await?;
        let device = device.context("inner TLS needs a device key")?;
        let inner = tokio_rustls::TlsConnector::from(inner_config(device, node)?)
            .connect(
                rustls::pki_types::ServerName::try_from(node.inner_server_name.clone())?,
                carrier,
            )
            .await?;
        Self::over(Box::new(inner), "127.0.0.1", target).await
    }

    async fn over(mut inner: Box<dyn Io>, host: &str, port: u16) -> anyhow::Result<Self> {
        secure_channel::write_open(
            &mut inner,
            &OpenRequest {
                version: 1,
                transport: Transport::Tcp,
                host: host.into(),
                port,
            },
        )
        .await
        .context("open write")?;
        inner.flush().await?;
        let ack = inner.read_u8().await.context("open acknowledgment")?;
        ensure!(ack == 0, "target refused");
        Ok(Self { inner })
    }

    pub(super) async fn ping(&mut self, text: &str) -> Result<()> {
        self.inner.write_all(text.as_bytes()).await?;
        self.inner.flush().await?;
        let mut back = vec![0; text.len()];
        tokio::time::timeout(Duration::from_secs(5), self.inner.read_exact(&mut back)).await??;
        ensure!(back == text.as_bytes(), "echo mismatch");
        Ok(())
    }
}

/// Echo target; counts connections it accepted.
pub(super) async fn echo_target() -> Result<(u16, Arc<Mutex<usize>>)> {
    echo_on("127.0.0.1").await
}

/// Echo target on `host` (the guests reach the host's LAN address).
pub(super) async fn echo_on(host: &str) -> Result<(u16, Arc<Mutex<usize>>)> {
    let listener = TcpListener::bind((host, 0)).await?;
    let port = listener.local_addr()?.port();
    let accepted = Arc::new(Mutex::new(0));
    let counter = accepted.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            *counter.lock().unwrap() += 1;
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    Ok((port, accepted))
}

/// The device's fleet opener on the stand: the same failure classes as the
/// client's own (`relay/fleet.rs`), the client's foreign-server rule.
pub(super) struct StandOpener<'a> {
    pub(super) device: &'a Device,
    pub(super) nodes: HashMap<String, NeighborSettings>,
    pub(super) target: u16,
    /// Every address this device opened TCP to.
    pub(super) dialed: Vec<String>,
}

impl ServerOpener for StandOpener<'_> {
    type Output = Flow;
    type Error = anyhow::Error;

    async fn open(
        &mut self,
        server: &Server,
        evidence: &AttemptEvidence,
    ) -> Result<Flow, AttemptFailure<anyhow::Error>> {
        let node = self
            .nodes
            .get(&server.id)
            .cloned()
            .ok_or_else(|| AttemptFailure {
                error: anyhow::anyhow!("no such node"),
                failure: Failure::Configuration,
            })?;
        self.dialed.push(node.address.clone());
        match Flow::open(self.device, &node, self.target).await {
            Ok(flow) => {
                evidence.mark_authenticated();
                Ok(flow)
            }
            Err(error) => {
                let failure = if is_foreign_server(&error) {
                    Failure::Trust
                } else if device_refusal(&error).is_some() {
                    Failure::Authorization
                } else {
                    Failure::TransportBeforeAuthentication
                };
                Err(AttemptFailure { error, failure })
            }
        }
    }
}

/// A foreign server: its own self-signed certificate under the expected name.
/// Records every byte the device sent it.
pub(super) async fn foreign_server(address: SocketAddr, name: &str) -> Result<Arc<Mutex<Vec<u8>>>> {
    let cert = rcgen::generate_simple_self_signed(vec![name.into()])?;
    let mut config = rustls::ServerConfig::builder_with_provider(aegis_core::tls_provider::inner())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into()),
        )?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind(address).await?;
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = log.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, seen) = (acceptor.clone(), seen.clone());
            tokio::spawn(async move {
                let recorder = Recorder {
                    inner: stream,
                    log: seen,
                };
                if let Ok(mut tls) = acceptor.accept(recorder).await {
                    let mut sink = Vec::new();
                    let _ = tls.read_to_end(&mut sink).await;
                }
            });
        }
    });
    Ok(log)
}

struct Recorder {
    inner: TcpStream,
    log: Arc<Mutex<Vec<u8>>>,
}

impl tokio::io::AsyncRead for Recorder {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if poll.is_ready() {
            let fresh = buf.filled()[before..].to_vec();
            self.log.lock().unwrap().extend_from_slice(&fresh);
        }
        poll
    }
}

impl tokio::io::AsyncWrite for Recorder {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// (type, length) of each TLS record.
pub(super) fn records(bytes: &[u8]) -> Vec<(u8, usize)> {
    let mut out = Vec::new();
    let mut rest = bytes;
    while rest.len() >= 5 {
        let length = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
        out.push((rest[0], length));
        rest = &rest[(5 + length).min(rest.len())..];
    }
    out
}

/// Only the outer hello reached the foreign server: one ClientHello record,
/// then at most a change-cipher-spec and one alert. No certificate, no data.
pub(super) fn only_outer_hello(bytes: &[u8]) -> bool {
    let seen = records(bytes);
    let Some(((22, _), rest)) = seen.split_first() else {
        return false;
    };
    bytes.get(5) == Some(&1)
        && rest.len() <= 2
        && rest
            .iter()
            .all(|record| matches!(record, (20, 1) | (21, 2)) || (record.0 == 23 && record.1 <= 24))
}
