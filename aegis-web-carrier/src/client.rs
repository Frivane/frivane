use crate::{
    convert, failed,
    protocol::{self, Frame, Reply, CANCEL, FIN, OPEN},
    rejected,
    settings::{CONTENT_TYPE, LONG_POLL_HOLD_MAX},
    tls_refused, Cancellation, ClientSettings, Credential, Descriptor, Limits, KEY_HEADER,
};
use bytes::Bytes;
use http::Request;
use rand::RngCore;
use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    net::TcpStream,
    sync::watch,
    task::JoinHandle,
};
use tokio_rustls::TlsConnector;

/// An authenticated outer TLS byte stream.
pub trait OuterIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> OuterIo for T {}
pub type OuterStream = Box<dyn OuterIo>;
/// One outer TLS handshake: the stream and the ALPN protocol the server chose.
pub type OuterConnect<'a> = Pin<
    Box<dyn std::future::Future<Output = io::Result<(OuterStream, Option<Vec<u8>>)>> + Send + 'a>,
>;

/// The outer TLS client the caller configured. It must verify the relay with
/// the caller's policy (explicit roots, server name, required ECH) before it
/// returns a stream. A TLS refusal must be `InvalidData`; a cut connection
/// keeps its own kind. This crate only checks that h2 was selected.
pub trait OuterTls: Send + Sync {
    fn connect(
        &self,
        name: rustls::pki_types::ServerName<'static>,
        tcp: TcpStream,
    ) -> OuterConnect<'_>;
}

impl OuterTls for TlsConnector {
    fn connect(
        &self,
        name: rustls::pki_types::ServerName<'static>,
        tcp: TcpStream,
    ) -> OuterConnect<'_> {
        Box::pin(async move {
            let tls = TlsConnector::connect(self, name, tcp).await?;
            let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
            Ok((Box::new(tls) as OuterStream, alpn))
        })
    }
}

/// Every task one stream session spawns: its pump, each request flight and
/// the HTTP/2 connection driver. A task counts until its future is dropped
/// (completed or cancelled, even before its first poll), so an owner that
/// drops or cancels the stream can wait until the whole chain has ended.
/// A caller that owns one before its first dial ([`Client::discover_with_tasks`]
/// and [`Client::connect_with_tasks`]) also counts the bootstrap connection's
/// driver and an ingress OPEN that fails or is cancelled before a stream exists.
#[derive(Clone, Default)]
pub struct SessionTasks(Arc<SessionTaskCount>);

#[derive(Default)]
struct SessionTaskCount {
    live: std::sync::atomic::AtomicUsize,
    ended: tokio::sync::Notify,
    /// Tasks ever spawned, for the attempt regressions.
    #[cfg(test)]
    spawned: std::sync::atomic::AtomicUsize,
}

struct SessionTaskGuard(Arc<SessionTaskCount>);

/// A session task. Fields drop in order: the future first, then the count.
struct Counted<F> {
    future: Pin<Box<F>>,
    _guard: SessionTaskGuard,
}

impl<F: std::future::Future> std::future::Future for Counted<F> {
    type Output = F::Output;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        self.future.as_mut().poll(cx)
    }
}

impl Drop for SessionTaskGuard {
    fn drop(&mut self) {
        if self.0.live.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.ended.notify_waiters();
        }
    }
}

impl SessionTasks {
    fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        // Counted before the spawn, released only after the future itself
        // was dropped (field order), even when it never ran.
        self.0.live.fetch_add(1, Ordering::AcqRel);
        #[cfg(test)]
        self.0.spawned.fetch_add(1, Ordering::AcqRel);
        tokio::spawn(Counted {
            future: Box::pin(future),
            _guard: SessionTaskGuard(Arc::clone(&self.0)),
        })
    }

    /// No task of this session is alive any more.
    pub fn is_idle(&self) -> bool {
        self.0.live.load(Ordering::Acquire) == 0
    }

    /// Tasks of this session that have not ended yet.
    pub fn live(&self) -> usize {
        self.0.live.load(Ordering::Acquire)
    }

    /// Resolve once no task of this session is alive.
    pub async fn ended(&self) {
        loop {
            let notified = self.0.ended.notified();
            if self.is_idle() {
                return;
            }
            notified.await;
        }
    }
}

/// A shared outer TLS client for bootstrap and ingress dials.
#[derive(Clone)]
pub struct Connector(
    Arc<dyn OuterTls>,
    &'static aegis_chrome_profile::ChromeProfile,
);

impl Connector {
    pub fn new(tls: impl OuterTls + 'static) -> Self {
        Self::new_with_profile(tls, aegis_chrome_profile::chrome_stable())
    }

    /// Keep H2 SETTINGS and the TLS connector on one catalog entry. The
    /// caller must derive `profile` from an admitted immutable selection.
    pub fn new_with_profile(
        tls: impl OuterTls + 'static,
        profile: &'static aegis_chrome_profile::ChromeProfile,
    ) -> Self {
        Self(Arc::new(tls), profile)
    }
}

impl From<TlsConnector> for Connector {
    fn from(connector: TlsConnector) -> Self {
        Self::new(connector)
    }
}

/// The largest descriptor body `discover` reads. The server's own descriptor
/// is a few hundred bytes of JSON.
const DESCRIPTOR_BODY_MAX: usize = 4096;

/// HTTP/2 client whose SETTINGS, connection window and, when asked, fetch POST
/// HEADERS priority come from the Chrome profile. Extended CONNECT passes
/// `false`: that handshake has no measured Chrome weight and writes no
/// PRIORITY flag.
pub fn chrome_profile_h2_builder(fetch_post_priority: bool) -> h2::client::Builder {
    chrome_profile_h2_builder_for(aegis_chrome_profile::chrome_stable(), fetch_post_priority)
}

pub fn chrome_profile_h2_builder_for(
    profile: &aegis_chrome_profile::ChromeProfile,
    fetch_post_priority: bool,
) -> h2::client::Builder {
    let http2 = &profile.http2;
    let mut builder = h2::client::Builder::new();
    for setting in &http2.settings {
        match setting.id {
            1 => {
                builder.header_table_size(setting.value);
            }
            2 => {
                builder.enable_push(setting.value != 0);
            }
            3 => {
                builder.max_concurrent_streams(setting.value);
            }
            4 => {
                builder.initial_window_size(setting.value);
            }
            5 => {
                builder.max_frame_size(setting.value);
            }
            6 => {
                builder.max_header_list_size(setting.value);
            }
            other => panic!("chrome profile setting {other} has no client builder setter"),
        }
    }
    if http2.connection_window_increment > 0 {
        let target = 65_535u32
            .checked_add(http2.connection_window_increment)
            .expect("chrome connection window fits in u32");
        builder.initial_connection_window_size(target);
    }
    if fetch_post_priority {
        let priority = http2
            .headers_priority
            .as_ref()
            .expect("chrome profile records HEADERS priority");
        builder.headers_priority(priority.dependency, priority.weight, priority.exclusive);
    }
    builder
}

/// Verified outer TLS must be configured by the existing native TLS policy.
pub struct Client;
impl Client {
    /// Explicit signed-route caller only. Never probe a legacy peer and never
    /// retry a new-contract refusal through the old header-key protocol.
    pub async fn discover_fetch(
        connector: impl Into<Connector>,
        bootstrap: SocketAddr,
        settings: &ClientSettings,
        credential: &Credential,
        limits: &Limits,
        contract: &crate::FetchPostContract,
    ) -> io::Result<Descriptor> {
        let tasks = SessionTasks::default();
        Self::discover_fetch_with_tasks(
            connector, bootstrap, settings, credential, limits, contract, &tasks,
        )
        .await
    }

    /// [`Self::discover_fetch`] whose bootstrap HTTP/2 driver counts in the
    /// caller's `tasks` from the moment it is spawned, exactly as
    /// [`Self::discover_with_tasks`] (finding 47 attempt custody). A refusal,
    /// an error or dropping this future part way only aborts that driver; the
    /// caller sees it end with [`SessionTasks::ended`]. One attempt may pass
    /// the same `tasks` to [`Self::connect_fetch_with_tasks`].
    pub async fn discover_fetch_with_tasks(
        connector: impl Into<Connector>,
        bootstrap: SocketAddr,
        settings: &ClientSettings,
        credential: &Credential,
        limits: &Limits,
        contract: &crate::FetchPostContract,
        tasks: &SessionTasks,
    ) -> io::Result<Descriptor> {
        crate::fetch::validate_client(contract)?;
        settings.validate()?;
        limits.validate()?;
        let connector = connector.into();
        let selected = aegis_chrome_profile::BrowserProfileId::parse(&contract.browser_profile_id)
            .ok_or_else(crate::fetch::refused)?;
        if selected.profile() != connector.1 {
            return Err(crate::fetch::refused());
        }
        let mut connection = Connection::open(
            connector,
            bootstrap,
            &settings.authority,
            limits,
            tasks.clone(),
        )
        .await
        .map_err(|_| crate::fetch::refused())?;
        connection.fetch = Some(contract.clone());
        Self::discover_on_connection(&mut connection, settings, credential, limits)
            .await
            .map_err(|_| crate::fetch::refused())
    }

    pub async fn connect_fetch(
        connector: impl Into<Connector>,
        settings: &ClientSettings,
        descriptor: Descriptor,
        credential: Credential,
        limits: Limits,
        contract: &crate::FetchPostContract,
    ) -> io::Result<WebStream> {
        let tasks = SessionTasks::default();
        Self::connect_fetch_with_tasks(
            connector, settings, descriptor, credential, limits, contract, &tasks,
        )
        .await
    }

    /// [`Self::connect_fetch`] whose ingress HTTP/2 driver, OPEN exchange
    /// and, once open, the stream's pump and finite POST flights count in the
    /// caller's `tasks` from the moment each is spawned, exactly as
    /// [`Self::connect_with_tasks`], including when the OPEN is refused or
    /// this future is dropped before it answers. The returned stream's
    /// [`WebStream::session_tasks`] is this same `tasks`.
    pub async fn connect_fetch_with_tasks(
        connector: impl Into<Connector>,
        settings: &ClientSettings,
        descriptor: Descriptor,
        credential: Credential,
        limits: Limits,
        contract: &crate::FetchPostContract,
        tasks: &SessionTasks,
    ) -> io::Result<WebStream> {
        crate::fetch::validate_client(contract)?;
        descriptor.validate(settings, &limits)?;
        let connector = connector.into();
        let selected = aegis_chrome_profile::BrowserProfileId::parse(&contract.browser_profile_id)
            .ok_or_else(crate::fetch::refused)?;
        if selected.profile() != connector.1 {
            return Err(crate::fetch::refused());
        }
        let mut connection = Connection::open(
            connector,
            descriptor.ingress,
            &descriptor.authority,
            &limits,
            tasks.clone(),
        )
        .await
        .map_err(|_| crate::fetch::refused())?;
        connection.fetch = Some(contract.clone());
        Self::connect_on_connection(connection, descriptor, credential, limits)
            .await
            .map_err(|_| crate::fetch::refused())
    }

    pub async fn discover(
        connector: impl Into<Connector>,
        bootstrap: SocketAddr,
        settings: &ClientSettings,
        credential: &Credential,
        limits: &Limits,
    ) -> io::Result<Descriptor> {
        let tasks = SessionTasks::default();
        Self::discover_with_tasks(connector, bootstrap, settings, credential, limits, &tasks).await
    }

    /// [`Self::discover`] whose bootstrap HTTP/2 driver counts in the
    /// caller's `tasks` from the moment it is spawned. An error, or dropping
    /// this future part way (a cancelled attempt), only aborts that driver;
    /// the caller sees it end with [`SessionTasks::ended`]. One attempt may
    /// pass the same `tasks` to [`Self::connect_with_tasks`].
    pub async fn discover_with_tasks(
        connector: impl Into<Connector>,
        bootstrap: SocketAddr,
        settings: &ClientSettings,
        credential: &Credential,
        limits: &Limits,
        tasks: &SessionTasks,
    ) -> io::Result<Descriptor> {
        settings.validate()?;
        limits.validate()?;
        let mut connection = Connection::open(
            connector.into(),
            bootstrap,
            &settings.authority,
            limits,
            tasks.clone(),
        )
        .await?;
        Self::discover_on_connection(&mut connection, settings, credential, limits).await
    }

    /// Use a caller-owned, already connected socket. A NetworkExtension must
    /// bind this socket to its admitted physical interface before connecting.
    /// The socket's exact peer is checked against the signed bootstrap pin
    /// by the caller; this API never opens a substitute socket.
    pub async fn discover_on(
        connector: impl Into<Connector>,
        tcp: TcpStream,
        bootstrap: SocketAddr,
        settings: &ClientSettings,
        credential: &Credential,
        limits: &Limits,
    ) -> io::Result<Descriptor> {
        let tasks = SessionTasks::default();
        Self::discover_on_with_tasks(
            connector, tcp, bootstrap, settings, credential, limits, &tasks,
        )
        .await
    }

    /// [`Self::discover_on`] with the caller-owned `tasks` of
    /// [`Self::discover_with_tasks`].
    pub async fn discover_on_with_tasks(
        connector: impl Into<Connector>,
        tcp: TcpStream,
        bootstrap: SocketAddr,
        settings: &ClientSettings,
        credential: &Credential,
        limits: &Limits,
        tasks: &SessionTasks,
    ) -> io::Result<Descriptor> {
        settings.validate()?;
        limits.validate()?;
        if tcp.peer_addr()? != bootstrap {
            return Err(rejected());
        }
        let mut connection = Connection::open_on(
            connector.into(),
            tcp,
            &settings.authority,
            limits,
            tasks.clone(),
        )
        .await?;
        Self::discover_on_connection(&mut connection, settings, credential, limits).await
    }

    async fn discover_on_connection(
        connection: &mut Connection,
        settings: &ClientSettings,
        credential: &Credential,
        limits: &Limits,
    ) -> io::Result<Descriptor> {
        let body = connection
            .request(
                &settings.authority,
                &settings.descriptor_path,
                credential,
                Bytes::new(),
                DESCRIPTOR_BODY_MAX,
                limits.request_timeout,
                // A 200 body over the bound, or with trailers, cannot be a
                // descriptor either: the same policy refusal as a bad field.
                crate::descriptor_rejected,
            )
            .await?;
        // The body arrived on verified TLS. A schema or parse failure is the
        // descriptor breaking policy, not a carrier that ended. `convert`
        // would report ConnectionAborted and the pool would try another
        // carrier. Drop the parser text so a field name or value cannot leak.
        let descriptor: Descriptor = serde_json::from_slice(&body).map_err(|error| {
            let _ = error;
            crate::descriptor_rejected()
        })?;
        descriptor.validate(settings, limits)?;
        Ok(descriptor)
    }
    pub async fn connect(
        connector: impl Into<Connector>,
        settings: &ClientSettings,
        descriptor: Descriptor,
        credential: Credential,
        limits: Limits,
    ) -> io::Result<WebStream> {
        let tasks = SessionTasks::default();
        Self::connect_with_tasks(connector, settings, descriptor, credential, limits, &tasks).await
    }

    /// [`Self::connect`] whose ingress HTTP/2 driver, OPEN exchange and,
    /// once open, the stream's pump and flights count in the caller's
    /// `tasks` from the moment each is spawned, including when the OPEN
    /// exchange fails or this future is dropped before it answers. The
    /// returned stream's [`WebStream::session_tasks`] is this same `tasks`.
    pub async fn connect_with_tasks(
        connector: impl Into<Connector>,
        settings: &ClientSettings,
        descriptor: Descriptor,
        credential: Credential,
        limits: Limits,
        tasks: &SessionTasks,
    ) -> io::Result<WebStream> {
        descriptor.validate(settings, &limits)?;
        let connection = Connection::open(
            connector.into(),
            descriptor.ingress,
            &descriptor.authority,
            &limits,
            tasks.clone(),
        )
        .await?;
        Self::connect_on_connection(connection, descriptor, credential, limits).await
    }

    /// Use a caller-owned ingress socket; no implicit TCP dial or alternate
    /// ingress is permitted after descriptor validation.
    pub async fn connect_on(
        connector: impl Into<Connector>,
        tcp: TcpStream,
        settings: &ClientSettings,
        descriptor: Descriptor,
        credential: Credential,
        limits: Limits,
    ) -> io::Result<WebStream> {
        let tasks = SessionTasks::default();
        Self::connect_on_with_tasks(
            connector, tcp, settings, descriptor, credential, limits, &tasks,
        )
        .await
    }

    /// [`Self::connect_on`] with the caller-owned `tasks` of
    /// [`Self::connect_with_tasks`].
    pub async fn connect_on_with_tasks(
        connector: impl Into<Connector>,
        tcp: TcpStream,
        settings: &ClientSettings,
        descriptor: Descriptor,
        credential: Credential,
        limits: Limits,
        tasks: &SessionTasks,
    ) -> io::Result<WebStream> {
        descriptor.validate(settings, &limits)?;
        if tcp.peer_addr()? != descriptor.ingress {
            return Err(rejected());
        }
        let connection = Connection::open_on(
            connector.into(),
            tcp,
            &descriptor.authority,
            &limits,
            tasks.clone(),
        )
        .await?;
        Self::connect_on_connection(connection, descriptor, credential, limits).await
    }

    async fn connect_on_connection(
        connection: Connection,
        descriptor: Descriptor,
        credential: Credential,
        limits: Limits,
    ) -> io::Result<WebStream> {
        let mut id = [0; 32];
        rand::thread_rng().fill_bytes(&mut id);
        let open = Frame {
            id,
            sequence: 0,
            ack: 0,
            flags: OPEN,
            data: Bytes::new(),
        };
        let response = connection
            .exchange(&descriptor, &credential, open, &limits)
            .await?;
        if response.fin || !response.data.is_empty() {
            return Err(rejected());
        }
        let (application, mut carrier) =
            tokio::io::duplex(descriptor.frame_bytes * descriptor.in_flight.max(1));
        let cancellation = Cancellation::default();
        let stop = cancellation.clone();
        let state = Arc::new(StreamState::default());
        let pumping_state = state.clone();
        let (terminal, terminal_rx) = watch::channel(false);
        let (failed_tx, failed_rx) = watch::channel(false);
        let tasks = connection.tasks.clone();
        let connection = Arc::new(connection);
        let pump = tasks.spawn(async move {
            let result = tokio::select! {biased;_=stop.cancelled()=>Ok(()),result=pump(&mut carrier,connection,descriptor,credential,limits,id,&pumping_state)=>result};
            if result.is_err() {
                // Publish the terminal failure before dropping the actual duplex
                // endpoint can wake an application reader with an apparent EOF.
                pumping_state.failed.store(true, Ordering::Release);
                failed_tx.send_replace(true);
            }
            terminal.send_replace(true);
            result
        });
        Ok(WebStream {
            io: application,
            pump: Some(pump),
            cancellation,
            state,
            terminal: terminal_rx,
            failure: failed_rx,
            tasks,
        })
    }
}
/// Dropping this stream cancels its pump and the pump-owned H2 driver. No
/// reconnection, carrier fallback, session replay or new application open occurs.
pub struct WebStream {
    io: DuplexStream,
    pump: Option<JoinHandle<io::Result<()>>>,
    cancellation: Cancellation,
    state: Arc<StreamState>,
    terminal: watch::Receiver<bool>,
    failure: watch::Receiver<bool>,
    tasks: SessionTasks,
}
#[derive(Default)]
struct StreamState {
    failed: AtomicBool,
    received_fin: AtomicBool,
}
impl StreamState {
    fn check(&self) -> io::Result<()> {
        if self.failed.load(Ordering::Acquire) {
            return Err(failed());
        }
        Ok(())
    }
}
impl WebStream {
    /// Observe any pump termination after this stream is transferred into
    /// inner TLS. A closed sender also means terminal (including task abort).
    /// The owning session must fail its packet gate when this resolves.
    pub fn terminal_watch(&self) -> watch::Receiver<bool> {
        self.terminal.clone()
    }

    /// Becomes true only when the ingress pump fails after the stream is open.
    /// A clean finish or a local cancel leaves it false.
    pub fn carrier_failure(&self) -> watch::Receiver<bool> {
        self.failure.clone()
    }

    /// The pump, flight and HTTP/2 driver tasks of this stream. Dropping or
    /// cancelling the stream only requests their end; this observes it.
    pub fn session_tasks(&self) -> SessionTasks {
        self.tasks.clone()
    }

    pub async fn cancel(mut self) {
        self.cancellation.cancel();
        if let Some(task) = self.pump.take() {
            task.abort();
            let _ = task.await;
        }
    }
}
impl Drop for WebStream {
    fn drop(&mut self) {
        self.cancellation.cancel();
        if let Some(task) = &self.pump {
            task.abort();
        }
    }
}
impl AsyncRead for WebStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Err(error) = self.state.check() {
            return Poll::Ready(Err(error));
        }
        let requested = buf.remaining();
        if requested == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        match Pin::new(&mut self.io).poll_read(cx, buf) {
            Poll::Ready(Ok(()))
                if buf.filled().len() == before
                    && !self.state.received_fin.load(Ordering::Acquire) =>
            {
                Poll::Ready(Err(failed()))
            }
            result => result,
        }
    }
}
impl AsyncWrite for WebStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Err(error) = self.state.check() {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(error) = self.state.check() {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(error) = self.state.check() {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
struct Connection {
    fetch: Option<crate::FetchPostContract>,
    send: h2::client::SendRequest<Bytes>,
    /// Held until the first POST is queued, so that POST is flushed with the
    /// HTTP/2 preface instead of after a round trip spent waiting for SETTINGS.
    pending: Mutex<Option<h2::client::Connection<OuterStream, Bytes>>>,
    driver: Mutex<Option<JoinHandle<()>>>,
    tasks: SessionTasks,
}
impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(driver) = self.driver.get_mut().unwrap().take() {
            driver.abort();
        }
        self.pending.get_mut().unwrap().take();
    }
}
impl Connection {
    async fn open(
        connector: Connector,
        address: SocketAddr,
        authority: &str,
        limits: &Limits,
        tasks: SessionTasks,
    ) -> io::Result<Self> {
        let name = rustls::pki_types::ServerName::try_from(authority.to_owned())
            .map_err(|_| rejected())?;
        tokio::time::timeout(limits.request_timeout, async {
            let tcp = Self::connect_prepared(address).await?;
            Self::handshake(connector, tcp, name, tasks).await
        })
        .await
        .map_err(convert)?
    }

    /// Bootstrap and ingress share this dial. Nagle is off and TCP keepalive
    /// matches Chrome's 45 second idle time before the socket is returned.
    async fn connect_prepared(address: SocketAddr) -> io::Result<TcpStream> {
        let stream = TcpStream::connect(address).await?;
        Self::prepare_carrier_socket(&stream)?;
        Ok(stream)
    }

    fn prepare_carrier_socket(stream: &TcpStream) -> io::Result<()> {
        stream.set_nodelay(true)?;
        aegis_core::set_chrome_tcp_keepalive(stream)?;
        Ok(())
    }

    async fn open_on(
        connector: Connector,
        tcp: TcpStream,
        authority: &str,
        limits: &Limits,
        tasks: SessionTasks,
    ) -> io::Result<Self> {
        let name = rustls::pki_types::ServerName::try_from(authority.to_owned())
            .map_err(|_| rejected())?;
        tokio::time::timeout(
            limits.request_timeout,
            Self::handshake(connector, tcp, name, tasks),
        )
        .await
        .map_err(convert)?
    }

    /// `tasks` counts the HTTP/2 driver this connection spawns (and the
    /// stream's pump and flights after an OPEN). Dropping the connection only
    /// aborts its driver; the owner of `tasks` observes the end.
    async fn handshake(
        connector: Connector,
        tcp: TcpStream,
        name: rustls::pki_types::ServerName<'static>,
        tasks: SessionTasks,
    ) -> io::Result<Self> {
        Self::prepare_carrier_socket(&tcp)?;
        #[cfg(all(test, unix))]
        keepalive_tests::record(&tcp);
        // TLS failures (certificate, alert, ECH) are InvalidData from every
        // outer stack; a reset, abort or EOF stays an ended carrier.
        let (tls, alpn) = connector.0.connect(name, tcp).await.map_err(|error| {
            if let Some(refusal) = aegis_core::outer_tls_refusal::find(&error) {
                // A static, public reason the operator must act on (the
                // relay's outer key). It carries no address or credential.
                io::Error::new(io::ErrorKind::InvalidData, refusal)
            } else if error.kind() == io::ErrorKind::InvalidData {
                tls_refused()
            } else {
                failed()
            }
        })?;
        if alpn.as_deref() != Some(b"h2".as_slice()) {
            return Err(rejected());
        }
        let (send, connection) = chrome_profile_h2_builder_for(connector.1, true)
            .handshake::<_, Bytes>(tls)
            .await
            .map_err(convert)?;
        Ok(Self {
            fetch: None,
            send,
            pending: Mutex::new(Some(connection)),
            driver: Mutex::new(None),
            tasks,
        })
    }

    /// Queueing the first request before the connection task runs lets the
    /// preface, SETTINGS and that POST leave in one flight.
    fn arm(&self) {
        let pending = self.pending.lock().unwrap().take();
        if let Some(connection) = pending {
            let driver = self.tasks.spawn(async move {
                let _ = connection.await;
            });
            *self.driver.lock().unwrap() = Some(driver);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn request(
        &self,
        authority: &str,
        path: &str,
        credential: &Credential,
        body: Bytes,
        max: usize,
        timeout: std::time::Duration,
        refused: fn() -> io::Error,
    ) -> io::Result<Bytes> {
        let result = tokio::time::timeout(timeout, async {
            let (request, body) = if let Some(contract) = &self.fetch {
                let body = credential.fetch_body(body)?;
                let request = contract.request(authority, path, body.len())?;
                (request, body)
            } else {
                let request = Request::builder()
                    .method("POST")
                    .uri(format!("https://{authority}{path}"))
                    .header("content-type", CONTENT_TYPE)
                    .header(KEY_HEADER, credential.header_value())
                    .body(())
                    .map_err(convert)?;
                (request, body)
            };
            let mut send = self.send.clone();
            send = send.ready().await.map_err(convert)?;
            let (response, stream) = send.send_request(request, false).map_err(convert)?;
            self.arm();
            let response = if self.fetch.is_some() {
                // A legacy/unknown peer may answer 404 and reset the upload
                // before its body gets credit. Preserve that authenticated
                // HTTP refusal; do not turn it into a retryable send error.
                let (sent, answer) = tokio::join!(protocol::send(stream, body), response);
                let answer = answer.map_err(convert)?;
                if answer.status() != http::StatusCode::OK {
                    return Err(crate::fetch::refused());
                }
                sent?;
                answer
            } else {
                protocol::send(stream, body).await?;
                response.await.map_err(convert)?
            };
            if response.status() != http::StatusCode::OK {
                return Err(if self.fetch.is_some() {
                    crate::fetch::refused()
                } else {
                    rejected()
                });
            }
            let expected_length = if self.fetch.is_some() {
                if response.headers().get_all("content-type").iter().count() != 1
                    || response
                        .headers()
                        .get("content-type")
                        .is_none_or(|v| v != "text/plain")
                    || response.headers().get_all("content-length").iter().count() != 1
                {
                    return Err(crate::fetch::refused());
                }
                Some(
                    response
                        .headers()
                        .get("content-length")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<usize>().ok())
                        .ok_or_else(crate::fetch::refused)?,
                )
            } else {
                None
            };
            let body = protocol::collect_or(response.into_body(), max, refused).await?;
            if expected_length.is_some_and(|n| n != body.len()) {
                return Err(crate::fetch::refused());
            }
            Ok(body)
        })
        .await
        .unwrap_or_else(|error| Err(convert(error)));
        if self.fetch.is_some() {
            result.map_err(|_| crate::fetch::refused())
        } else {
            result
        }
    }
    async fn exchange(
        &self,
        descriptor: &Descriptor,
        credential: &Credential,
        frame: Frame,
        limits: &Limits,
    ) -> io::Result<Reply> {
        let sequence = frame.sequence;
        let id = frame.id;
        // An empty poll is the long-poll. The server answers it within one
        // request_timeout to commit, its hold, and one more to answer. Every
        // other request keeps the short upload timeout.
        let timeout = if frame.data.is_empty() && frame.flags & (FIN | OPEN | CANCEL) == 0 {
            LONG_POLL_HOLD_MAX + limits.request_timeout * 2
        } else {
            limits.request_timeout
        };
        let body = self
            .request(
                &descriptor.authority,
                &descriptor.path,
                credential,
                frame.encode(),
                protocol::RESPONSE_HEADER + descriptor.frame_bytes,
                timeout,
                rejected,
            )
            .await?;
        let reply = Reply::decode(body, descriptor.frame_bytes)?;
        if reply.id != id || reply.sequence != sequence {
            return Err(rejected());
        }
        Ok(reply)
    }
}
struct Flight {
    carried: bool,
    sequence: u64,
    flags: u8,
    data: Bytes,
    task: JoinHandle<io::Result<Reply>>,
}
/// A dropped JoinHandle detaches its task. Each flight owns the connection,
/// so a detached held poll would keep the TCP connection, and the server's
/// session, open for its whole hold after the stream was cancelled.
impl Drop for Flight {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// One poll of `read`. `None` means nothing is waiting.
///
/// This is not a timer. `timeout(Duration::ZERO)` still registers a runtime
/// deadline, and Windows delivers that clock about every 15.6ms. The echo of
/// an upload is a later empty POST, so a zero timeout on this read waits out
/// one tick per echo.
async fn poll_read_now<R>(read: &mut R, bytes: &mut [u8]) -> Option<io::Result<usize>>
where
    R: AsyncRead + Unpin,
{
    let mut polled = false;
    std::future::poll_fn(|cx| {
        if polled {
            return Poll::Ready(None);
        }
        polled = true;
        let mut buf = ReadBuf::new(bytes);
        match Pin::new(&mut *read).poll_read(cx, &mut buf) {
            Poll::Ready(Ok(())) => Poll::Ready(Some(Ok(buf.filled().len()))),
            Poll::Ready(Err(error)) => Poll::Ready(Some(Err(error))),
            Poll::Pending => Poll::Ready(None),
        }
    })
    .await
}

fn launch(
    connection: &Arc<Connection>,
    descriptor: &Descriptor,
    credential: &Credential,
    limits: &Limits,
    mut frame: Frame,
) -> Flight {
    frame.ack = frame.sequence - 1;
    let carried = !frame.data.is_empty() || frame.flags == FIN;
    let stored = frame.data.clone();
    let sequence = frame.sequence;
    let flags = frame.flags;
    let descriptor = descriptor.clone();
    let credential = credential.clone();
    let limits = limits.clone();
    let connection = Arc::clone(connection);
    let task = connection.tasks.clone().spawn(async move {
        connection
            .exchange(&descriptor, &credential, frame, &limits)
            .await
    });
    Flight {
        carried,
        sequence,
        flags,
        data: stored,
        task,
    }
}

async fn pump(
    carrier: &mut DuplexStream,
    connection: Arc<Connection>,
    descriptor: Descriptor,
    credential: Credential,
    limits: Limits,
    id: [u8; 32],
    state: &StreamState,
) -> io::Result<()> {
    let (mut read, mut write) = tokio::io::split(carrier);
    let mut sequence = 1u64;
    let mut upload_closed = false;
    let mut download_closed = false;
    // The server answers with bytes queued before this upload, so the echo of
    // a frame is a later reply. Data POSTs fill the operator's in-flight
    // window; each one is still at most one frame. While a reply is still
    // outstanding or just carried bytes, empty POSTs may fill that same
    // window. A quiet stream keeps a single empty POST and, after two empty
    // replies, waits poll_interval.
    let mut await_remote = false;
    let mut bytes = vec![0; descriptor.frame_bytes];
    let window = descriptor.in_flight.max(1);
    let mut flights: VecDeque<Flight> = VecDeque::new();
    loop {
        while flights.len() < window {
            let empty_waiting = flights.iter().any(|flight| !flight.carried);
            if upload_closed {
                if download_closed {
                    break;
                }
                // A reply that just carried bytes, or a frame still unanswered,
                // is a busy stream: empty POSTs may fill the window, one frame
                // each. A quiet stream keeps a single empty POST and waits
                // poll_interval after two empty replies.
                if !await_remote && (empty_waiting || !flights.is_empty()) {
                    break;
                }
                if !await_remote {
                    tokio::time::sleep(limits.poll_interval).await;
                }
                flights.push_back(launch(
                    &connection,
                    &descriptor,
                    &credential,
                    &limits,
                    Frame {
                        id,
                        sequence,
                        ack: 0,
                        flags: 0,
                        data: Bytes::new(),
                    },
                ));
                sequence = sequence.checked_add(1).ok_or_else(failed)?;
                continue;
            }
            // A busy stream (a carried upload, or any reply still out) must
            // notice an idle application read without arming the runtime
            // clock. A quiet stream still waits poll_interval, so it does not
            // POST on every turn.
            let busy = await_remote || !flights.is_empty();
            let mut read_now = if busy {
                poll_read_now(&mut read, &mut bytes).await
            } else {
                tokio::time::timeout(limits.poll_interval, read.read(&mut bytes))
                    .await
                    .ok()
            };
            // The reply to a carried frame is the bytes queued before it, so
            // one empty POST has to leave once the application has stopped
            // writing. Yield once first: an open is two small writes, and an
            // empty POST between them costs a round trip. The yield is a
            // scheduler turn, not a timer.
            if read_now.is_none() && !empty_waiting && flights.iter().any(|flight| flight.carried) {
                tokio::task::yield_now().await;
                read_now = poll_read_now(&mut read, &mut bytes).await;
            }
            match read_now {
                Some(Ok(0)) => {
                    upload_closed = true;
                    flights.push_back(launch(
                        &connection,
                        &descriptor,
                        &credential,
                        &limits,
                        Frame {
                            id,
                            sequence,
                            ack: 0,
                            flags: FIN,
                            data: Bytes::new(),
                        },
                    ));
                    sequence = sequence.checked_add(1).ok_or_else(failed)?;
                }
                Some(Ok(n)) => {
                    let data = Bytes::copy_from_slice(&bytes[..n]);
                    flights.push_back(launch(
                        &connection,
                        &descriptor,
                        &credential,
                        &limits,
                        Frame {
                            id,
                            sequence,
                            ack: 0,
                            flags: 0,
                            data,
                        },
                    ));
                    sequence = sequence.checked_add(1).ok_or_else(failed)?;
                    await_remote = true;
                }
                Some(Err(error)) => return Err(error),
                None => {
                    if !empty_waiting
                        && (flights.iter().any(|flight| flight.carried) || flights.is_empty())
                    {
                        flights.push_back(launch(
                            &connection,
                            &descriptor,
                            &credential,
                            &limits,
                            Frame {
                                id,
                                sequence,
                                ack: 0,
                                flags: 0,
                                data: Bytes::new(),
                            },
                        ));
                        sequence = sequence.checked_add(1).ok_or_else(failed)?;
                    }
                    break;
                }
            }
        }
        let Some(mut front) = flights.pop_front() else {
            if upload_closed && download_closed {
                return Ok(());
            }
            continue;
        };
        // A held empty POST must not stall bytes the application already
        // wrote. Replies stay in order; the new POST just joins the window.
        let reply = loop {
            let room = !upload_closed && flights.len() + 1 < window;
            tokio::select! {
                biased;
                result = &mut front.task => {
                    break match result.map_err(|_| failed())? {
                        Ok(reply) => reply,
                        Err(_) => {
                            connection
                                .exchange(
                                    &descriptor,
                                    &credential,
                                    Frame {
                                        id,
                                        sequence: front.sequence,
                                        ack: front.sequence - 1,
                                        flags: front.flags,
                                        data: front.data.clone(),
                                    },
                                    &limits,
                                )
                                .await?
                        }
                    };
                }
                incoming = read.read(&mut bytes), if room => {
                    match incoming {
                        Ok(0) => {
                            upload_closed = true;
                            flights.push_back(launch(
                                &connection,
                                &descriptor,
                                &credential,
                                &limits,
                                Frame {
                                    id,
                                    sequence,
                                    ack: 0,
                                    flags: FIN,
                                    data: Bytes::new(),
                                },
                            ));
                            sequence = sequence.checked_add(1).ok_or_else(failed)?;
                        }
                        Ok(n) => {
                            let data = Bytes::copy_from_slice(&bytes[..n]);
                            flights.push_back(launch(
                                &connection,
                                &descriptor,
                                &credential,
                                &limits,
                                Frame {
                                    id,
                                    sequence,
                                    ack: 0,
                                    flags: 0,
                                    data,
                                },
                            ));
                            sequence = sequence.checked_add(1).ok_or_else(failed)?;
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
        };
        await_remote = front.carried || !reply.data.is_empty();
        if !reply.data.is_empty() {
            tokio::time::timeout(limits.request_timeout, write.write_all(&reply.data))
                .await
                .map_err(convert)??;
        }
        if reply.fin && !download_closed {
            // Only the protocol's explicit ordered FIN authorizes a clean EOF.
            state.received_fin.store(true, Ordering::Release);
            write.shutdown().await?;
            download_closed = true;
        }
        if upload_closed && download_closed && flights.is_empty() {
            return Ok(());
        }
    }
}

#[cfg(all(test, unix))]
mod keepalive_tests {
    use super::*;
    use std::sync::Mutex;

    struct Fact {
        nodelay: bool,
        keepalive: bool,
        idle: i32,
        interval: i32,
    }

    static FACTS: Mutex<Vec<Fact>> = Mutex::new(Vec::new());

    pub(super) fn record(stream: &TcpStream) {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        let read = |level, name| {
            let mut value: libc::c_int = -1;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    level,
                    name,
                    &mut value as *mut libc::c_int as *mut libc::c_void,
                    &mut len,
                )
            };
            assert_eq!(rc, 0, "getsockopt");
            value
        };
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        let idle_name = libc::TCP_KEEPALIVE;
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        let idle_name = libc::TCP_KEEPIDLE;
        FACTS.lock().unwrap().push(Fact {
            nodelay: stream.nodelay().unwrap(),
            keepalive: read(libc::SOL_SOCKET, libc::SO_KEEPALIVE) != 0,
            idle: read(libc::IPPROTO_TCP, idle_name),
            interval: read(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL),
        });
    }

    fn configs() -> (tokio_rustls::TlsAcceptor, tokio_rustls::TlsConnector) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let certified = rcgen::generate_simple_self_signed(vec!["site.test".into()]).unwrap();
        let cert = certified.cert.der().clone();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())
            .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec()];
        let mut client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"h2".to_vec()];
        (
            tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server)),
            tokio_rustls::TlsConnector::from(std::sync::Arc::new(client)),
        )
    }

    /// Bootstrap and ingress are the sockets `discover` and `connect` dial.
    /// Both must carry Chrome's 45 second keepalive, not only `TCP_NODELAY`.
    #[tokio::test]
    async fn bootstrap_and_ingress_sockets_use_chrome_keepalive() {
        use crate::{Cancellation, Credential, Server, ServerSettings};
        use std::path::PathBuf;
        use tokio::net::TcpListener;
        use tokio::sync::mpsc;
        FACTS.lock().unwrap().clear();
        let (acceptor, connector) = configs();
        let settings = crate::ClientSettings {
            authority: "site.test".into(),
            descriptor_path: "/private/descriptor".into(),
            credential_file: PathBuf::from(if cfg!(windows) {
                "C:/fixture/private/key"
            } else {
                "/fixture/private/key"
            }),
        };
        let key = Credential::from_private_bytes(zeroize::Zeroizing::new(vec![b'a'; 64])).unwrap();
        let limits = crate::Limits::default();
        let server = Server::new(
            ServerSettings {
                client: settings.clone(),
                site_html: "<title>Site</title>".into(),
                fetch_contracts: Vec::new(),
            },
            key.clone(),
            limits.clone(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, mut accepted) = mpsc::channel(4);
        let stop = Cancellation::default();
        let task = tokio::spawn(server.serve(listener, acceptor, sender, stop.clone()));
        let descriptor = Client::discover(connector.clone(), address, &settings, &key, &limits)
            .await
            .expect("bootstrap");
        let _stream = Client::connect(connector, &settings, descriptor, key, limits)
            .await
            .expect("ingress");
        let _ = accepted.try_recv();
        stop.cancel();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), task).await;
        let facts = FACTS.lock().unwrap();
        let mut problems = Vec::new();
        if facts.len() < 2 {
            problems.push(format!(
                "bootstrap and ingress each open a socket, saw {}",
                facts.len()
            ));
        }
        for (index, fact) in facts.iter().enumerate() {
            if !fact.nodelay {
                problems.push(format!("{index}: Nagle is still on"));
            }
            // Chrome sets the probe interval on Linux and Android. On Apple
            // systems it sets only TCP_KEEPALIVE and the interval stays the
            // OS default, as aegis_core::set_chrome_tcp_keepalive does.
            let interval_matches =
                cfg!(any(target_os = "macos", target_os = "ios")) || fact.interval == 45;
            if !fact.keepalive {
                problems.push(format!(
                    "{index}: SO_KEEPALIVE is off, idle={}s interval={}s",
                    fact.idle, fact.interval
                ));
            } else if fact.idle != 45 || !interval_matches {
                problems.push(format!(
                    "{index}: keepalive is {}s idle / {}s interval",
                    fact.idle, fact.interval
                ));
            }
        }
        assert!(problems.is_empty(), "{problems:?}");
    }
}

/// Frames the web-response client writes on a loopback TLS socket.
/// `Connection::handshake` is the dial both bootstrap and ingress use.
#[cfg(test)]
mod chrome_preface_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn explicit_profile_changes_h2_settings_instead_of_using_global_chrome() {
        let mut other = aegis_chrome_profile::chrome_stable().clone();
        let setting = other
            .http2
            .settings
            .iter_mut()
            .find(|setting| setting.id == 1)
            .expect("measured header table setting");
        setting.value += 1;
        // The peer SETTINGS exchange is outside this inert fixture. Compare
        // the client preface and the first complete SETTINGS frame.
        let settings_end = 24 + 9 + other.http2.settings.len() * 6;
        let expected = other.http2_preface()[..settings_end].to_vec();
        assert_ne!(
            expected,
            aegis_chrome_profile::chrome_stable().http2_preface()[..settings_end]
        );
        let (client, mut wire) = tokio::io::duplex(expected.len() + 32);
        let handshake = tokio::spawn(async move {
            let (_, connection) = chrome_profile_h2_builder_for(&other, false)
                .handshake::<_, Bytes>(client)
                .await
                .expect("H2 client setup");
            let _ = connection.await;
        });
        let mut actual = vec![0; expected.len()];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            wire.read_exact(&mut actual),
        )
        .await
        .expect("H2 preface deadline")
        .expect("H2 preface bytes");
        handshake.abort();
        assert_eq!(actual, expected);
    }

    fn tls_pair() -> (tokio_rustls::TlsAcceptor, tokio_rustls::TlsConnector) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let certified = rcgen::generate_simple_self_signed(vec!["site.test".into()]).unwrap();
        let cert = certified.cert.der().clone();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())
            .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec()];
        let mut client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"h2".to_vec()];
        (
            tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server)),
            tokio_rustls::TlsConnector::from(std::sync::Arc::new(client)),
        )
    }

    fn frames(mut data: &[u8]) -> Vec<(u8, u8, Vec<u8>)> {
        let mut out = Vec::new();
        while data.len() >= 9 {
            let length = u32::from_be_bytes([0, data[0], data[1], data[2]]) as usize;
            if data.len() < 9 + length {
                break;
            }
            out.push((data[3], data[4], data[9..9 + length].to_vec()));
            data = &data[9 + length..];
        }
        out
    }

    #[tokio::test]
    async fn web_response_handshake_writes_the_chrome_fetch_post_frames() {
        let profile = aegis_chrome_profile::chrome_stable();
        let preface = profile.http2_preface();
        let priority = profile
            .http2
            .headers_priority
            .clone()
            .expect("profile records fetch POST priority");
        let mut word = priority.dependency;
        if priority.exclusive {
            word |= 0x8000_0000;
        }
        let mut prefix = word.to_be_bytes().to_vec();
        prefix.push(priority.weight);

        let (acceptor, connector) = tls_pair();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let expected = preface.len();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 2048];
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
            while got.len() < expected && tokio::time::Instant::now() < deadline {
                match tokio::time::timeout(
                    std::time::Duration::from_millis(300),
                    tls.read(&mut buf),
                )
                .await
                {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
                    Ok(Err(_)) => break,
                }
            }
            tls.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
            while got.len() < expected + 32 && tokio::time::Instant::now() < deadline {
                match tokio::time::timeout(
                    std::time::Duration::from_millis(300),
                    tls.read(&mut buf),
                )
                .await
                {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
                    Ok(Err(_)) => break,
                }
            }
            got
        });

        let tcp = TcpStream::connect(address).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("site.test".to_owned()).unwrap();
        let client = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            Connection::handshake(
                Connector::from(connector),
                tcp,
                name,
                SessionTasks::default(),
            ),
        )
        .await
        .expect("handshake timed out")
        .expect("handshake");
        let mut send = client.send.clone();
        let request = http::Request::builder()
            .method("POST")
            .uri("https://site.test/page")
            .body(())
            .unwrap();
        let (_response, _stream) = send.send_request(request, true).expect("queue POST");
        client.arm();
        let got = tokio::time::timeout(std::time::Duration::from_secs(4), server)
            .await
            .expect("server timed out")
            .unwrap();

        assert!(
            got.starts_with(&preface),
            "web-response preface is not the Chrome profile"
        );
        let headers = frames(&got[preface.len()..])
            .into_iter()
            .find(|frame| frame.0 == 1)
            .expect("HEADERS frame");
        assert_eq!(headers.1 & 0x20, 0x20, "fetch POST PRIORITY flag");
        assert!(
            headers.2.starts_with(&prefix),
            "fetch POST priority {:02x?} != {:02x?}",
            &headers.2[..headers.2.len().min(5)],
            prefix
        );
    }
}

#[cfg(test)]
mod session_task_tests {
    use super::SessionTasks;
    use std::time::Duration;

    struct SlowDrop(std::sync::Arc<std::sync::atomic::AtomicBool>);
    impl Drop for SlowDrop {
        fn drop(&mut self) {
            std::thread::sleep(Duration::from_millis(100));
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_task_counts_until_its_future_is_dropped_even_before_its_first_poll() {
        let tasks = SessionTasks::default();
        assert!(tasks.is_idle());
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let slow = SlowDrop(dropped.clone());
        let task = tasks.spawn(async move {
            let _slow = slow;
            std::future::pending::<()>().await;
        });
        // Counted synchronously at spawn, before any poll.
        assert_eq!(tasks.live(), 1);
        task.abort();
        tokio::time::timeout(Duration::from_secs(5), tasks.ended())
            .await
            .expect("an aborted task ends");
        // Idle is reported only after the cancelled future was dropped.
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
        assert!(tasks.is_idle());
        let finished = tasks.spawn(async { 7 });
        assert_eq!(finished.await.unwrap(), 7);
        assert!(tasks.is_idle());
    }
}

/// Review P2 (finding 47): one caller-owned `SessionTasks` counts every task
/// of a web-response attempt from the moment it is spawned: the bootstrap
/// HTTP/2 driver, the ingress HTTP/2 driver and, once open, the pump and its
/// flights. The attempt is dropped while the bootstrap POST or the ingress
/// OPEN still waits for its answer, its OPEN is refused, or it opens and the
/// stream is dropped. Each time the caller's `ended()` resolves only after
/// every outer stream those drivers held was dropped, although each such drop
/// is slow and runs after the abort on another worker. Every case runs on the
/// legacy header-key route and on a signed finite fetch POST route
/// (`*_fetch_with_tasks`), whose attempt must be owned the same way.
#[cfg(test)]
mod attempt_task_tests {
    use super::*;
    use crate::{Cancellation, Server, ServerSettings};
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;
    use tokio_rustls::TlsAcceptor;

    const SLOW_DROP: Duration = Duration::from_millis(150);

    #[derive(Clone, Default)]
    struct Streams {
        created: Arc<AtomicUsize>,
        dropped: Arc<AtomicUsize>,
    }

    /// Outer TLS whose streams take `SLOW_DROP` to drop: a TLS and socket
    /// teardown still running after the task that owned it was aborted.
    struct SlowTls {
        tls: TlsConnector,
        streams: Streams,
    }

    struct SlowStream {
        io: Option<OuterStream>,
        dropped: Arc<AtomicUsize>,
    }

    impl Drop for SlowStream {
        fn drop(&mut self) {
            std::thread::sleep(SLOW_DROP);
            drop(self.io.take());
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl SlowStream {
        fn io(&mut self) -> Pin<&mut OuterStream> {
            Pin::new(self.io.as_mut().expect("stream is open"))
        }
    }

    impl AsyncRead for SlowStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.io().poll_read(cx, buf)
        }
    }

    impl AsyncWrite for SlowStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.io().poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.io().poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.io().poll_shutdown(cx)
        }
    }

    impl OuterTls for SlowTls {
        fn connect(
            &self,
            name: rustls::pki_types::ServerName<'static>,
            tcp: TcpStream,
        ) -> OuterConnect<'_> {
            Box::pin(async move {
                let (io, alpn) = <TlsConnector as OuterTls>::connect(&self.tls, name, tcp).await?;
                self.streams.created.fetch_add(1, Ordering::SeqCst);
                let slow = SlowStream {
                    io: Some(io),
                    dropped: self.streams.dropped.clone(),
                };
                Ok((Box::new(slow) as OuterStream, alpn))
            })
        }
    }

    struct Fixture {
        acceptor: TlsAcceptor,
        connector: Connector,
        streams: Streams,
        settings: ClientSettings,
        key: Credential,
    }

    fn fixture() -> Fixture {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let certified = rcgen::generate_simple_self_signed(vec!["site.test".into()]).unwrap();
        let cert = certified.cert.der().clone();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())
            .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec()];
        let mut client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"h2".to_vec()];
        let streams = Streams::default();
        Fixture {
            acceptor: TlsAcceptor::from(Arc::new(server)),
            connector: Connector::new(SlowTls {
                tls: TlsConnector::from(Arc::new(client)),
                streams: streams.clone(),
            }),
            streams,
            settings: ClientSettings {
                authority: "site.test".into(),
                descriptor_path: "/private/descriptor".into(),
                credential_file: std::path::PathBuf::from(if cfg!(windows) {
                    "C:/fixture/private/key"
                } else {
                    "/fixture/private/key"
                }),
            },
            key: Credential::from_private_bytes(zeroize::Zeroizing::new(vec![b'a'; 64])).unwrap(),
        }
    }

    impl Fixture {
        /// The real carrier server, advertising `ingress` in its descriptor
        /// and admitting the templates of `route`.
        fn serve(
            &self,
            listener: TcpListener,
            ingress: SocketAddr,
            route: Route,
        ) -> (Cancellation, mpsc::Receiver<crate::AcceptedSession>) {
            let server = Server::new(
                ServerSettings {
                    client: self.settings.clone(),
                    site_html: "<title>Site</title>".into(),
                    fetch_contracts: route.contracts(),
                },
                self.key.clone(),
                Limits::default(),
            )
            .unwrap();
            let (sender, accepted) = mpsc::channel(4);
            let stop = Cancellation::default();
            tokio::spawn(server.serve_at(
                listener,
                ingress,
                self.acceptor.clone(),
                sender,
                stop.clone(),
            ));
            (stop, accepted)
        }

        /// An HTTP/2 peer on verified TLS that reports each POST and then
        /// holds it unanswered (`None`) or answers it with `status`.
        fn peer(
            &self,
            listener: TcpListener,
            status: Option<http::StatusCode>,
        ) -> mpsc::UnboundedReceiver<()> {
            let (posted, seen) = mpsc::unbounded_channel();
            let acceptor = self.acceptor.clone();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    let posted = posted.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let Ok(mut connection) = h2::server::handshake(tls).await else {
                            return;
                        };
                        let mut held = Vec::new();
                        while let Some(Ok((request, mut respond))) = connection.accept().await {
                            let _ = posted.send(());
                            match status {
                                None => held.push((request, respond)),
                                Some(status) => {
                                    let response =
                                        http::Response::builder().status(status).body(()).unwrap();
                                    let _ = respond.send_response(response, true);
                                }
                            }
                        }
                    });
                }
            });
            seen
        }

        /// The caller's tasks end only after every outer stream was dropped,
        /// and they counted every task the attempt spawned.
        async fn assert_ended(
            &self,
            tasks: &SessionTasks,
            streams: usize,
            spawned: usize,
            case: &str,
        ) {
            tokio::time::timeout(Duration::from_secs(5), tasks.ended())
                .await
                .unwrap_or_else(|_| panic!("{case}: the attempt's tasks did not end"));
            assert_eq!(
                self.streams.created.load(Ordering::SeqCst),
                streams,
                "{case}: outer connections opened"
            );
            assert_eq!(
                self.streams.dropped.load(Ordering::SeqCst),
                streams,
                "{case}: the caller's tasks ended while an HTTP/2 worker still held its stream"
            );
            let counted = tasks.0.spawned.load(Ordering::SeqCst);
            assert!(
                counted >= spawned,
                "{case}: the caller counted {counted} tasks, the attempt spawned at least {spawned}"
            );
        }
    }

    async fn listener() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        (listener, address)
    }

    /// The two client routes of one web-response attempt: the legacy
    /// header-key POST and the signed finite fetch POST. Both take the
    /// caller's `tasks` before their first dial.
    #[derive(Clone, Copy, Debug)]
    enum Route {
        Legacy,
        Fetch,
    }

    const ROUTES: [Route; 2] = [Route::Legacy, Route::Fetch];

    impl Route {
        /// The carrier server's templates: legacy-only, or dual with the
        /// one explicit fetch template the client presents.
        fn contracts(self) -> Vec<crate::FetchPostContract> {
            match self {
                Route::Legacy => Vec::new(),
                Route::Fetch => vec![crate::fetch::fixture()],
            }
        }

        async fn discover(
            self,
            fixture: &Fixture,
            bootstrap: SocketAddr,
            limits: &Limits,
            tasks: &SessionTasks,
        ) -> io::Result<Descriptor> {
            match self {
                Route::Legacy => {
                    Client::discover_with_tasks(
                        fixture.connector.clone(),
                        bootstrap,
                        &fixture.settings,
                        &fixture.key,
                        limits,
                        tasks,
                    )
                    .await
                }
                Route::Fetch => {
                    Client::discover_fetch_with_tasks(
                        fixture.connector.clone(),
                        bootstrap,
                        &fixture.settings,
                        &fixture.key,
                        limits,
                        &crate::fetch::fixture(),
                        tasks,
                    )
                    .await
                }
            }
        }

        async fn connect(
            self,
            fixture: &Fixture,
            descriptor: Descriptor,
            limits: Limits,
            tasks: &SessionTasks,
        ) -> io::Result<WebStream> {
            match self {
                Route::Legacy => {
                    Client::connect_with_tasks(
                        fixture.connector.clone(),
                        &fixture.settings,
                        descriptor,
                        fixture.key.clone(),
                        limits,
                        tasks,
                    )
                    .await
                }
                Route::Fetch => {
                    Client::connect_fetch_with_tasks(
                        fixture.connector.clone(),
                        &fixture.settings,
                        descriptor,
                        fixture.key.clone(),
                        limits,
                        &crate::fetch::fixture(),
                        tasks,
                    )
                    .await
                }
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn caller_tasks_cover_a_bootstrap_cancelled_before_its_descriptor() {
        for route in ROUTES {
            let fixture = fixture();
            let (bootstrap, address) = listener().await;
            let mut posted = fixture.peer(bootstrap, None);
            let tasks = SessionTasks::default();
            let limits = Limits::default();
            {
                let attempt = route.discover(&fixture, address, &limits, &tasks);
                tokio::pin!(attempt);
                tokio::select! {
                    outcome = &mut attempt => panic!(
                        "{route:?}: a held bootstrap answered: {:?}",
                        outcome.map(|_| ())
                    ),
                    _ = posted.recv() => {}
                }
                // The held POST's HTTP/2 driver already belongs to the caller.
                assert_eq!(
                    tasks.live(),
                    1,
                    "{route:?}: bootstrap driver not counted by the caller"
                );
            }
            // Dropping the attempt above cancelled it before any descriptor.
            fixture
                .assert_ended(&tasks, 1, 1, &format!("{route:?} bootstrap"))
                .await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn caller_tasks_cover_an_ingress_cancelled_before_its_open_answer() {
        for route in ROUTES {
            let fixture = fixture();
            let (ingress, ingress_address) = listener().await;
            let (bootstrap, address) = listener().await;
            let mut posted = fixture.peer(ingress, None);
            let (stop, _accepted) = fixture.serve(bootstrap, ingress_address, route);
            let tasks = SessionTasks::default();
            let limits = Limits::default();
            {
                let attempt = async {
                    let descriptor = route.discover(&fixture, address, &limits, &tasks).await?;
                    route
                        .connect(&fixture, descriptor, limits.clone(), &tasks)
                        .await
                };
                tokio::pin!(attempt);
                tokio::select! {
                    outcome = &mut attempt => panic!(
                        "{route:?}: a held OPEN answered: {:?}",
                        outcome.map(|_| ())
                    ),
                    _ = posted.recv() => {}
                }
                assert!(
                    tasks.live() >= 1,
                    "{route:?}: ingress driver not counted by the caller"
                );
            }
            fixture
                .assert_ended(&tasks, 2, 2, &format!("{route:?} ingress OPEN"))
                .await;
            stop.cancel();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn caller_tasks_cover_a_refused_open() {
        for route in ROUTES {
            let fixture = fixture();
            let (ingress, ingress_address) = listener().await;
            let (bootstrap, address) = listener().await;
            let _posted = fixture.peer(ingress, Some(http::StatusCode::FORBIDDEN));
            let (stop, _accepted) = fixture.serve(bootstrap, ingress_address, route);
            let tasks = SessionTasks::default();
            let limits = Limits::default();
            let descriptor = route
                .discover(&fixture, address, &limits, &tasks)
                .await
                .unwrap_or_else(|error| panic!("{route:?}: bootstrap: {error}"));
            let refused = route.connect(&fixture, descriptor, limits, &tasks).await;
            assert!(
                refused.is_err(),
                "{route:?}: a refused OPEN opened a stream"
            );
            fixture
                .assert_ended(&tasks, 2, 2, &format!("{route:?} refused OPEN"))
                .await;
            stop.cancel();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn caller_tasks_cover_an_opened_stream_and_its_bootstrap() {
        for route in ROUTES {
            let fixture = fixture();
            let (listener, address) = listener().await;
            let (stop, _accepted) = fixture.serve(listener, address, route);
            let tasks = SessionTasks::default();
            let limits = Limits::default();
            let descriptor = route
                .discover(&fixture, address, &limits, &tasks)
                .await
                .unwrap_or_else(|error| panic!("{route:?}: bootstrap: {error}"));
            let stream = route
                .connect(&fixture, descriptor, limits, &tasks)
                .await
                .unwrap_or_else(|error| panic!("{route:?}: ingress: {error}"));
            assert!(
                Arc::ptr_eq(&stream.session_tasks().0, &tasks.0),
                "{route:?}: the stream reports another task set than its caller's"
            );
            assert!(
                tasks.live() >= 2,
                "{route:?}: ingress driver and pump are the caller's"
            );
            drop(stream);
            // Bootstrap driver, ingress driver and pump at least.
            fixture
                .assert_ended(&tasks, 2, 3, &format!("{route:?} opened stream"))
                .await;
            stop.cancel();
        }
    }
}
