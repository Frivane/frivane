//! cfg(test)-only enrolled QUIC relay behind a UDP latency link, as
//! aegis-server serves one (session/quic.rs, session/secure.rs): a Retry for
//! every new address, one CONNECT per connection, inner mTLS, then a
//! PolicyAck (and its version 2 refresh stream) or one Open. The link holds
//! every datagram for RTT/2 each way and may swallow the datagrams of client
//! sockets it has not seen before: a path on which no new dial completes
//! while the open connections still work.
use super::*;
use aegis_core::secure_channel::quic_datagram::{self, Binding, Keys};
use std::{
    collections::{hash_map::Entry, HashMap},
    sync::{
        atomic::{AtomicBool, AtomicU8},
        Mutex,
    },
};
use tokio::net::UdpSocket;

/// What the relay has served, for a test to read while it runs.
#[derive(Default)]
pub(crate) struct Served {
    /// QUIC connections whose outer handshake completed.
    pub(crate) connections: AtomicUsize,
    /// Connections that asked for a PolicyAck first.
    pub(crate) ack_connections: AtomicUsize,
    /// PolicyAcks written, on any connection.
    pub(crate) acks: AtomicUsize,
    opens: Mutex<Vec<(u16, u8)>>,
    /// DNS questions that reached the relay's target.
    questions: AtomicUsize,
    /// Datagrams of unseen client sockets are dropped while set.
    strangers_dropped: AtomicBool,
    /// Every n-th DNS question stays unanswered; zero: none.
    dns_drop_every: AtomicUsize,
    /// Every datagram is dropped both ways while set.
    blackhole: AtomicBool,
    /// The device is refused, as the registry does once it is revoked.
    revoked: AtomicBool,
    refreshes: AtomicU8,
    /// How many of the next carriers are answered without datagrams.
    plain_answers: AtomicUsize,
    /// Every Open of this port ends its connection with no status, as
    /// aegis-server 0.3.51 does with a target its policy refuses.
    refused_port: AtomicUsize,
}

/// How the relay treats its version 2 PolicyAck requests.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Refreshes {
    Kept = 0,
    /// The version is unknown: the channel ends without an answer.
    Unknown = 1,
    /// The next request on a kept channel ends it; then as `Kept`.
    CutOnce = 2,
    /// A channel stays open and answers nothing after its first request.
    Silent = 3,
}

impl Served {
    /// (port, Open version) of every accepted Open of `port`.
    pub(crate) fn opens(&self, port: u16) -> Vec<u8> {
        let opens = self.opens.lock().unwrap();
        opens
            .iter()
            .filter(|(held, _)| *held == port)
            .map(|(_, version)| *version)
            .collect()
    }

    pub(crate) fn drop_strangers(&self, drop: bool) {
        self.strangers_dropped.store(drop, Ordering::SeqCst);
    }

    pub(crate) fn drop_every_nth_question(&self, nth: usize) {
        self.dns_drop_every.store(nth, Ordering::SeqCst);
    }

    pub(crate) fn blackhole(&self, drop: bool) {
        self.blackhole.store(drop, Ordering::SeqCst);
    }

    pub(crate) fn revoke(&self) {
        self.revoked.store(true, Ordering::SeqCst);
    }

    pub(crate) fn refreshes(&self, mode: Refreshes) {
        self.refreshes.store(mode as u8, Ordering::SeqCst);
    }

    pub(crate) fn answer_plainly(&self, carriers: usize) {
        self.plain_answers.store(carriers, Ordering::SeqCst);
    }

    /// Whether this carrier is answered without datagrams.
    fn plain(&self) -> bool {
        let left = |left: usize| left.checked_sub(1);
        self.plain_answers
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, left)
            .is_ok()
    }

    pub(crate) fn refuse_port(&self, port: u16) {
        self.refused_port.store(port.into(), Ordering::SeqCst);
    }

    fn refreshes_are(&self, mode: Refreshes) -> bool {
        self.refreshes.load(Ordering::SeqCst) == mode as u8
    }
}

pub(crate) struct QuicRelay {
    served: Arc<Served>,
    shutdown: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl QuicRelay {
    /// Serve `tree`'s device on UDP `address`, RTT away.
    pub(crate) fn spawn(tree: &ReadyTree, address: SocketAddr, rtt: Duration) -> Self {
        let identity = RelayIdentity::for_tree(tree);
        let reply = AckReply::for_tree(tree);
        let (cert, key) = tree.outer_server_der();
        let link = std::net::UdpSocket::bind(address).unwrap();
        link.set_nonblocking(true).unwrap();
        let served = Arc::new(Served::default());
        let held = served.clone();
        let (shutdown, stop) = oneshot::channel::<()>();
        let thread = thread::Builder::new()
            .name("aegis-ne-test-quic-relay".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async move {
                    let endpoint = endpoint(cert, key);
                    let relay = endpoint.local_addr().unwrap();
                    let link = Arc::new(UdpSocket::from_std(link).unwrap());
                    tokio::select! {
                        _ = stop => {}
                        () = forward(link, relay, rtt / 2, held.clone()) => {}
                        () = accept(endpoint, identity, reply, held) => {}
                    }
                });
                runtime.shutdown_background();
            })
            .unwrap();
        Self {
            served,
            shutdown: Some(shutdown),
            thread: Some(thread),
        }
    }

    pub(crate) fn served(&self) -> &Arc<Served> {
        &self.served
    }
}

impl Drop for QuicRelay {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn endpoint(cert: CertificateDer<'static>, key: Vec<u8>) -> quinn::Endpoint {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(quic)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap()
}

/// Pass datagrams between `link` and `relay`, each held for `delay`. Every
/// client socket gets its own socket towards the relay, as behind a NAT.
async fn forward(link: Arc<UdpSocket>, relay: SocketAddr, delay: Duration, served: Arc<Served>) {
    let mut clients: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
    let mut tasks = tokio::task::JoinSet::new();
    let mut bytes = vec![0; 65_535];
    loop {
        let Ok((read, client)) = link.recv_from(&mut bytes).await else {
            continue;
        };
        if served.blackhole.load(Ordering::SeqCst) {
            continue;
        }
        if let Entry::Vacant(place) = clients.entry(client) {
            if served.strangers_dropped.load(Ordering::SeqCst) {
                continue;
            }
            let up = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            up.connect(relay).await.unwrap();
            let (down, back, served) = (up.clone(), link.clone(), served.clone());
            tasks.spawn(async move {
                let mut bytes = vec![0; 65_535];
                while let Ok(read) = down.recv(&mut bytes).await {
                    if served.blackhole.load(Ordering::SeqCst) {
                        continue;
                    }
                    let (packet, back) = (bytes[..read].to_vec(), back.clone());
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        let _ = back.send_to(&packet, client).await;
                    });
                }
            });
            place.insert(up);
        }
        let (packet, up) = (bytes[..read].to_vec(), clients[&client].clone());
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let _ = up.send(&packet).await;
        });
    }
}

async fn accept(
    endpoint: quinn::Endpoint,
    identity: RelayIdentity,
    reply: AckReply,
    served: Arc<Served>,
) {
    let mut tasks = tokio::task::JoinSet::new();
    while let Some(incoming) = endpoint.accept().await {
        if !incoming.remote_address_validated() {
            let _ = incoming.retry();
            continue;
        }
        let (inner, reply, served) = (identity.inner.clone(), reply.clone(), served.clone());
        tasks.spawn(async move {
            // A client that goes away ends its own connection only.
            let _ = serve(incoming, inner, reply, served).await;
        });
        while tasks.try_join_next().is_some() {}
    }
}

type Ended = Result<(), Box<dyn std::error::Error + Send + Sync>>;

const DATA: u64 = 0;
const HEADERS: u64 = 1;
/// A control stream (type 0) opening with SETTINGS (type 4, 4 bytes): extended
/// CONNECT (0x08) and H3 datagrams (0x33), as aegis-server sends them.
const SETTINGS: [u8; 7] = [0, 4, 4, 0x08, 1, 0x33, 1];

/// A QUIC variable-length integer, or None at a clean end of the stream.
async fn read_varint(recv: &mut quinn::RecvStream) -> io::Result<Option<u64>> {
    let first = match recv.read_u8().await {
        Ok(first) => first,
        Err(end) if end.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut value = u64::from(first & 0x3f);
    for _ in 1..1 << (first >> 6) {
        value = (value << 8) | u64::from(recv.read_u8().await?);
    }
    Ok(Some(value))
}

/// One H3 frame: its type and body.
async fn read_frame(recv: &mut quinn::RecvStream) -> io::Result<Option<(u64, Vec<u8>)>> {
    let Some(kind) = read_varint(recv).await? else {
        return Ok(None);
    };
    let length = read_varint(recv).await?.ok_or(io::ErrorKind::InvalidData)?;
    let mut body = vec![0; length as usize];
    AsyncReadExt::read_exact(recv, &mut body).await?;
    Ok(Some((kind, body)))
}

async fn write_frame(send: &mut quinn::SendStream, kind: u64, body: &[u8]) -> io::Result<()> {
    // The length in its four-byte form, whatever it is.
    let mut frame = vec![kind as u8];
    frame.extend_from_slice(&(body.len() as u32 | 0x8000_0000).to_be_bytes());
    frame.extend_from_slice(body);
    AsyncWriteExt::write_all(send, &frame).await
}

async fn serve(
    incoming: quinn::Incoming,
    inner: Server,
    reply: AckReply,
    served: Arc<Served>,
) -> Ended {
    let connection = incoming.accept()?.await?;
    served.connections.fetch_add(1, Ordering::SeqCst);
    // Kept open: closing a control stream ends the H3 connection.
    let mut control = connection.open_uni().await?;
    control.write_all(&SETTINGS).await?;
    let (mut send, mut recv) = connection.accept_bi().await?;
    while read_frame(&mut recv).await?.ok_or("no request")?.0 != HEADERS {}
    if served.revoked.load(Ordering::SeqCst) {
        return Err("device revoked".into());
    }
    let binding = Binding::new(connection.clone(), u64::from(send.id()))?;
    let header = quic_datagram::HEADER.as_bytes();
    let version = quic_datagram::VERSION.as_bytes();
    // QPACK without the dynamic table: static entry 25 is `:status 200`,
    // then one field with a literal name of 7 bytes or more.
    let mut fields = vec![0, 0, 0xc0 | 25];
    if !served.plain() {
        fields.extend_from_slice(&[0x27, header.len() as u8 - 7]);
        fields.extend_from_slice(header);
        fields.push(version.len() as u8);
        fields.extend_from_slice(version);
    }
    write_frame(&mut send, HEADERS, &fields).await?;
    let (app, wire) = tokio::io::duplex(64 * 1024);
    let (mut local_read, mut local_write) = tokio::io::split(wire);
    let uplink = async {
        while let Some((kind, body)) = read_frame(&mut recv).await? {
            if kind == DATA {
                local_write.write_all(&body).await?;
            }
        }
        local_write.shutdown().await?;
        Ended::Ok(())
    };
    let downlink = async {
        let mut bytes = [0; 16 * 1024];
        loop {
            let read = local_read.read(&mut bytes).await?;
            if read == 0 {
                send.finish()?;
                return Ended::Ok(());
            }
            write_frame(&mut send, DATA, &bytes[..read]).await?;
        }
    };
    let session = async {
        let session = serve_inner(app, inner, binding, reply, served);
        session.await.map_err(Into::into)
    };
    // The session's end passes on its last bytes, then the connection lives
    // until the client has them.
    let ended = async { tokio::try_join!(session, downlink).map(|_| ()) };
    let uplink = async {
        uplink.await?;
        std::future::pending().await
    };
    tokio::select! {
        ended = ended => ended?,
        failed = uplink => return failed,
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), connection.closed()).await;
    Ok(())
}

async fn serve_inner(
    carrier: tokio::io::DuplexStream,
    server: Server,
    binding: Binding,
    reply: AckReply,
    served: Arc<Served>,
) -> io::Result<()> {
    let mut inner = server.accept(carrier).await?;
    let mut material = zeroize::Zeroizing::new([0; 64]);
    inner
        .get_ref()
        .1
        .export_keying_material(&mut *material, quic_datagram::EXPORTER, None)
        .map_err(io::Error::other)?;
    let open = match policy_ack::read_request(&mut inner).await? {
        policy_ack::ChannelRequest::Open(open) => open,
        policy_ack::ChannelRequest::PolicyAck(request) => {
            served.ack_connections.fetch_add(1, Ordering::SeqCst);
            let refreshes = request.refreshes();
            if refreshes && served.refreshes_are(Refreshes::Unknown) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            policy_ack::write_ack(&mut inner, &reply.clone().ack(request.nonce)).await?;
            served.acks.fetch_add(1, Ordering::SeqCst);
            if refreshes {
                refresh(&mut inner, reply, &served).await?;
            }
            return inner.shutdown().await;
        }
    };
    let port = open.port;
    served.opens.lock().unwrap().push((port, open.version));
    if served.refused_port.load(Ordering::SeqCst) == usize::from(port) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    inner.write_u8(0).await?;
    inner.flush().await?;
    match (open.transport, open.version) {
        (Transport::Udp, 2) => {
            let (mut data, pump) =
                quic_datagram::channel(binding, Keys::new(material, false), inner);
            tokio::select! {
                pumped = pump => pumped,
                answered = answer(&mut data, port, &served) => answered,
            }
        }
        (Transport::Udp, _) => {
            answer(&mut inner, port, &served).await?;
            inner.shutdown().await
        }
        (Transport::Tcp, _) => {
            let (mut read, mut write) = tokio::io::split(inner);
            let mut bytes = [0; 4096];
            loop {
                match read.read(&mut bytes).await? {
                    0 => return write.shutdown().await,
                    some => {
                        write.write_all(&bytes[..some]).await?;
                        write.flush().await?;
                    }
                }
            }
        }
    }
}

/// `serve_policy_refresh`: idle, paced and version-checked as the server does.
async fn refresh<S: AsyncRead + AsyncWrite + Unpin>(
    inner: &mut S,
    reply: AckReply,
    served: &Served,
) -> io::Result<()> {
    let mut previous: Option<tokio::time::Instant> = None;
    loop {
        let next = tokio::time::timeout(
            policy_ack::REFRESH_REQUEST_TIMEOUT,
            policy_ack::read_refresh_request(inner),
        );
        let Some(request) = next.await.map_err(|_| io::ErrorKind::TimedOut)?? else {
            return Ok(());
        };
        if previous.is_some_and(|at| at.elapsed() < policy_ack::REFRESH_MIN_INTERVAL) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let first = previous.is_none();
        previous = Some(tokio::time::Instant::now());
        if served.revoked.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if !first && served.refreshes_are(Refreshes::CutOnce) {
            served.refreshes(Refreshes::Kept);
            return Err(io::ErrorKind::ConnectionReset.into());
        }
        if !first && served.refreshes_are(Refreshes::Silent) {
            std::future::pending::<()>().await;
        }
        policy_ack::write_ack(inner, &reply.clone().ack(request.nonce)).await?;
        served.acks.fetch_add(1, Ordering::SeqCst);
    }
}

async fn answer<S: AsyncRead + AsyncWrite + Unpin>(
    inner: &mut S,
    port: u16,
    served: &Served,
) -> io::Result<()> {
    while let Some(payload) = datagram::read(inner).await? {
        if port != 53 {
            datagram::write(inner, &payload).await?;
            continue;
        }
        let asked = served.questions.fetch_add(1, Ordering::SeqCst) + 1;
        let every = served.dns_drop_every.load(Ordering::SeqCst);
        if every != 0 && asked.is_multiple_of(every) {
            continue;
        }
        if let Some(reply) = dns_answer(&payload) {
            datagram::write(inner, &reply).await?;
        }
    }
    Ok(())
}
