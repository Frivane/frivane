#[path = "server_request.rs"]
mod request;

#[path = "server_rotation.rs"]
mod rotation;

#[path = "server_exchange.rs"]
mod exchange;

use crate::{
    convert, failed,
    protocol::{self, Frame, Reply, CANCEL, FIN, OPEN},
    rejected,
    settings::{now_ms, CONTENT_TYPE, LONG_POLL_HOLD_MAX, LONG_POLL_HOLD_MIN},
    Cancellation, Credential, Descriptor, InMemorySessionLedger, Limits, ServerSettings,
    SessionLedger,
};
use bytes::Bytes;
use http::{Method, Request, Response};
use rand::{Rng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicU8, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::TcpListener,
    sync::{mpsc, Notify, Semaphore},
    task::{JoinHandle, JoinSet},
    time::Instant,
};
use tokio_rustls::TlsAcceptor;

struct Lifetime {
    opened: Instant,
    state: AtomicU8,
    completed_at_ns: AtomicU64,
    limits: Limits,
}
impl Lifetime {
    fn expired(&self, last: Instant) -> bool {
        let state = self.state.load(Ordering::Acquire);
        let fixed = self.opened.elapsed() >= self.limits.max_lifetime
            || last.elapsed() >= self.limits.idle_timeout;
        let drain = state == 3
            && self
                .opened
                .elapsed()
                .as_nanos()
                .saturating_sub(self.completed_at_ns.load(Ordering::Acquire) as u128)
                >= self.limits.request_timeout.as_nanos();
        if state == 2 {
            return true;
        }
        if fixed || drain {
            self.cancel();
            return true;
        }
        if state == 0 && self.opened.elapsed() >= self.limits.unauthenticated_timeout {
            // Authentication can finish between timer polling and this check.
            // Cancel only if the state is still unauthenticated at the CAS.
            return self
                .state
                .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
                || self.state.load(Ordering::Acquire) == 2;
        }
        false
    }
    fn cancel(&self) {
        self.state.store(2, Ordering::Release);
    }
    fn finished(&self) {
        // Admitted sessions last at most one hour. Saturation also prevents
        // wraparound if an application is retained long after cancellation.
        self.completed_at_ns.store(
            u64::try_from(self.opened.elapsed().as_nanos()).unwrap_or(u64::MAX),
            Ordering::Release,
        );
        loop {
            let state = self.state.load(Ordering::Acquire);
            let next = match state {
                0 => 2,
                1 => 3,
                _ => return,
            };
            if self
                .state
                .compare_exchange(state, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return;
            }
        }
    }
}
/// Call only after successful inner `accept_with_lease`; this never authorizes egress.
#[derive(Clone)]
pub struct AuthenticationHandle(Arc<Lifetime>);
impl AuthenticationHandle {
    pub fn mark_authenticated(&self) -> io::Result<()> {
        if self.0.opened.elapsed() >= self.0.limits.unauthenticated_timeout
            || self.0.opened.elapsed() >= self.0.limits.max_lifetime
        {
            return Err(rejected());
        }
        self.0
            .state
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| rejected())?;
        Ok(())
    }
    pub fn cancel(&self) {
        self.0.cancel();
    }
}
pub struct AcceptedSession {
    stream: ApplicationStream,
    authentication: AuthenticationHandle,
    peer_ip: IpAddr,
}
impl AcceptedSession {
    pub fn peer_ip(&self) -> IpAddr {
        self.peer_ip
    }
    pub fn into_parts(self) -> (ApplicationStream, AuthenticationHandle) {
        (self.stream, self.authentication)
    }
}
/// Application ownership ends authenticated admission. A fixed drain interval
/// lets already prepared final TLS bytes complete; requests cannot extend it.
pub struct ApplicationStream {
    io: DuplexStream,
    lifetime: Arc<Lifetime>,
}
impl Drop for ApplicationStream {
    fn drop(&mut self) {
        self.lifetime.finished();
    }
}
impl tokio::io::AsyncRead for ApplicationStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl tokio::io::AsyncWrite for ApplicationStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
struct Upload {
    data: Bytes,
    fin: bool,
}
struct Download {
    data: Bytes,
    fin: bool,
}
struct CachedReply {
    sequence: u64,
    digest: [u8; 32],
    reply: Bytes,
    /// A retry was answered with `reply`. A held poll for this sequence may
    /// no longer add bytes: the client already has its answer.
    replayed: bool,
}
enum ExchangeStep {
    Wait,
    Ready(Option<mpsc::Sender<Upload>>, Option<(u64, Bytes)>),
    /// Cached reply for `sequence`. `fence` is the session's `next` when the
    /// cache was read; the ledger has to confirm that fence before the reply
    /// is served again.
    Cached {
        fence: u64,
        sequence: u64,
        reply: Bytes,
    },
}
/// Wakes a held empty POST. `epoch` moves on every download and every upload,
/// so a hold that starts after one is not left waiting for a notification
/// that already went by.
#[derive(Default)]
struct Downloads {
    epoch: AtomicU64,
    notify: Notify,
}
impl Downloads {
    fn wake(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.notify.notify_waiters();
    }
}
enum Committed {
    Reply(Bytes),
    Held(Held),
}
/// A committed empty reply whose request waits for bytes.
struct Held {
    session: Arc<Session>,
    id: [u8; 32],
    sequence: u64,
    reply: Bytes,
    epoch: u64,
    slot: HoldSlot,
}
/// The session's one hold and one of the server's hold permits. Both return
/// when this drops, including when a backstop cancels the request.
struct HoldSlot {
    session: Arc<Session>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}
impl Drop for HoldSlot {
    fn drop(&mut self) {
        self.session.long_poll_held.store(false, Ordering::Release);
    }
}
struct SessionData {
    next: u64,
    previous_digest: [u8; 32],
    previous_reply: Bytes,
    /// Committed replies still inside the operator's in-flight window.
    /// A retry of one of these sequences returns the same bytes and does not
    /// submit the upload again.
    recent: VecDeque<CachedReply>,
    last_activity: Instant,
    up: mpsc::Sender<Upload>,
    down: mpsc::Receiver<Download>,
    input_closed: bool,
    output_closed: bool,
}
struct Session {
    rotation_peer: Option<IpAddr>,
    frame_bytes: usize,
    _ledger_claim: ClaimedLedgerSession,
    owner: u64,
    ingress: SocketAddr,
    path: String,
    lifetime: Arc<Lifetime>,
    data: Mutex<SessionData>,
    exchange_lock: tokio::sync::Mutex<()>,
    progress: Arc<Notify>,
    /// Wakes the one empty POST a quiet session is allowed to hold.
    downloads: Arc<Downloads>,
    /// At most one empty POST waits for bytes. Another empty POST is answered
    /// at once, so a client cannot pin the whole window for the long-poll.
    /// Set and cleared only through [`HoldSlot`].
    long_poll_held: AtomicBool,
    worker: JoinHandle<()>,
    cancellation: Cancellation,
}
struct ClaimedLedgerSession {
    ledger: Arc<dyn SessionLedger>,
    id: [u8; 32],
    owner: u64,
}
impl Drop for ClaimedLedgerSession {
    fn drop(&mut self) {
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let ledger = self.ledger.clone();
            let id = self.id;
            let owner = self.owner;
            runtime.spawn(async move {
                let _ = ledger.release(id, owner).await;
            });
        }
        // A runtime crash still leaves the bounded expiry as the capacity
        // fallback; it never makes a stale claim valid again.
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.lifetime.cancel();
        self.cancellation.cancel();
        self.worker.abort();
    }
}
#[derive(Clone, Copy, Debug)]
pub struct ServerStats {
    pub active_sessions: usize,
    pub active_connections: usize,
    pub active_requests: usize,
    /// Saturating resource accept-error count across this server's listeners.
    pub resource_accept_errors: u64,
    /// Independent observation, not a health flag or a coherent count/code pair.
    pub last_resource_accept_errno: Option<i32>,
}
#[derive(Default)]
struct ResourceAcceptObservations {
    count: AtomicU64,
    last_errno: AtomicI32,
}
impl ResourceAcceptObservations {
    fn observe(&self, raw_errno: i32) {
        let _ = self
            .count
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_add(1))
            });
        self.last_errno.store(raw_errno, Ordering::Relaxed);
    }
    fn snapshot(&self) -> (u64, Option<i32>) {
        let code = self.last_errno.load(Ordering::Relaxed);
        (
            self.count.load(Ordering::Relaxed),
            (code != 0).then_some(code),
        )
    }
}
fn resource_accept_errno(error: &io::Error) -> Option<i32> {
    let raw = error.raw_os_error()?;
    // sys/errno.h: ENOMEM, ENFILE, EMFILE, ENOBUFS on Darwin.
    #[cfg(target_os = "macos")]
    const CODES: &[i32] = &[12, 23, 24, 55];
    // Linux libc constants: ENOMEM, ENFILE, EMFILE; ENOBUFS has a
    // platform-specific value, checked here only on x86_64 and aarch64.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    const CODES: &[i32] = &[12, 23, 24, 105];
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "x86_64", target_arch = "aarch64"))
    ))]
    const CODES: &[i32] = &[12, 23, 24];
    // WinSock WSAEMFILE and WSAENOBUFS, never the CRT/Unix errno values.
    #[cfg(windows)]
    const CODES: &[i32] = &[10_024, 10_055];
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    const CODES: &[i32] = &[];
    CODES.contains(&raw).then_some(raw)
}
struct PublishedDescriptor {
    value: Descriptor,
    expires: Instant,
}
pub struct Server {
    settings: ServerSettings,
    credential: Credential,
    limits: Limits,
    descriptor: Mutex<Option<PublishedDescriptor>>,
    sessions: Mutex<HashMap<[u8; 32], Arc<Session>>>,
    rotation_connections: Mutex<HashMap<u64, std::sync::Weak<Session>>>,
    open_lock: tokio::sync::Mutex<()>,
    ledger: Arc<dyn SessionLedger>,
    connections: Arc<Semaphore>,
    requests: Arc<Semaphore>,
    /// Held empty POSTs across all sessions: at most half of `requests`, so
    /// quiet sessions never leave uploads without a request permit.
    held_polls: Arc<Semaphore>,
    resource_accept: ResourceAcceptObservations,
}
impl Server {
    pub fn new(
        settings: ServerSettings,
        credential: Credential,
        limits: Limits,
    ) -> io::Result<Arc<Self>> {
        Self::with_ledger(
            settings,
            credential,
            limits,
            Arc::new(InMemorySessionLedger::default()),
        )
    }

    /// Provide a shared atomic ledger for session fencing across instances.
    /// Application bytes and authentication remain owned by this process.
    pub fn with_ledger(
        settings: ServerSettings,
        credential: Credential,
        limits: Limits,
        ledger: Arc<dyn SessionLedger>,
    ) -> io::Result<Arc<Self>> {
        settings.validate()?;
        limits.validate()?;
        if !settings.fetch_contracts.is_empty() && limits.max_requests < 2 {
            return Err(crate::fetch::refused());
        }
        Ok(Arc::new(Self {
            connections: Arc::new(Semaphore::new(limits.max_connections)),
            requests: Arc::new(Semaphore::new(limits.max_requests)),
            // Below two request permits no poll is held: one held poll would
            // be every permit.
            held_polls: Arc::new(Semaphore::new(limits.max_requests / 2)),
            settings,
            credential,
            limits,
            descriptor: Mutex::new(None),
            sessions: Mutex::new(HashMap::new()),
            rotation_connections: Mutex::new(HashMap::new()),
            open_lock: tokio::sync::Mutex::new(()),
            ledger,
            resource_accept: ResourceAcceptObservations::default(),
        }))
    }
    /// Publish a new *already bound* ingress. Old sessions retain their ingress
    /// and route; rotation never replays or migrates them to a different ingress.
    pub fn rotate_ingress(&self, ingress: SocketAddr) -> io::Result<Descriptor> {
        if ingress.port() == 0 || ingress.ip().is_unspecified() || ingress.ip().is_multicast() {
            return Err(rejected());
        }
        let mut current = self.descriptor.lock().map_err(|_| failed())?;
        let generation = current.as_ref().map_or(Ok(1), |d| {
            d.value.generation.checked_add(1).ok_or_else(rejected)
        })?;
        let mut random = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut random);
        let path = format!(
            "/response/{}",
            random
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let descriptor = Descriptor {
            version: 1,
            authority: self.settings.client.authority.clone(),
            ingress,
            path,
            generation,
            expires_unix_ms: now_ms()?
                .checked_add(self.limits.descriptor_lifetime.as_millis() as u64)
                .ok_or_else(rejected)?,
            frame_bytes: if self.limits.tcp_rotation.enabled {
                self.limits
                    .frame_bytes
                    .min(self.limits.tcp_rotation.frame_bytes())
            } else {
                self.limits.frame_bytes
            },
            in_flight: self.limits.in_flight,
        };
        *current = Some(PublishedDescriptor {
            value: descriptor.clone(),
            expires: Instant::now() + self.limits.descriptor_lifetime,
        });
        Ok(descriptor)
    }
    pub fn descriptor(&self) -> io::Result<Descriptor> {
        let current = self.descriptor.lock().map_err(|_| failed())?;
        let current = current.as_ref().ok_or_else(rejected)?;
        if Instant::now() >= current.expires {
            return Err(rejected());
        }
        Ok(current.value.clone())
    }
    pub fn stats(&self) -> ServerStats {
        let (resource_accept_errors, last_resource_accept_errno) = self.resource_accept.snapshot();
        ServerStats {
            active_sessions: self.sessions.lock().map(|s| s.len()).unwrap_or(0),
            active_connections: self.limits.max_connections - self.connections.available_permits(),
            active_requests: self.limits.max_requests - self.requests.available_permits(),
            resource_accept_errors,
            last_resource_accept_errno,
        }
    }
    fn cleanup(&self) {
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.retain(|_, session| {
                let expired = session
                    .data
                    .lock()
                    .map(|data| session.lifetime.expired(data.last_activity))
                    .unwrap_or(true);
                if expired {
                    session.lifetime.cancel();
                }
                !expired
            });
        }
    }
    fn remove_owner(&self, owner: u64) {
        if let Ok(mut connections) = self.rotation_connections.lock() {
            connections.remove(&owner);
        }
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.retain(|_, s| s.rotation_peer.is_some() || s.owner != owner);
        }
    }
    fn authenticated_owner(&self, owner: u64) -> bool {
        self.rotation_authenticated(owner)
            || self.sessions.lock().is_ok_and(|sessions| {
                sessions.values().any(|s| {
                    s.owner == owner && matches!(s.lifetime.state.load(Ordering::Acquire), 1 | 3)
                })
            })
    }
    /// One owner for all listener tasks. Cancellation stops and joins children,
    /// request tasks included: none is alive when this returns.
    /// A second invocation on a new bound listener may share this server for rotation.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        acceptor: TlsAcceptor,
        accepted: mpsc::Sender<AcceptedSession>,
        stop: Cancellation,
    ) -> io::Result<()> {
        let ingress = listener.local_addr()?;
        self.serve_at(listener, ingress, acceptor, accepted, stop)
            .await
    }
    /// Operator-provided advertised address for an already bound listener.
    /// Supports a wildcard/private bind behind an explicitly configured NAT;
    /// it never chooses or provisions external addresses.
    pub async fn serve_at(
        self: Arc<Self>,
        listener: TcpListener,
        ingress: SocketAddr,
        acceptor: TlsAcceptor,
        accepted: mpsc::Sender<AcceptedSession>,
        stop: Cancellation,
    ) -> io::Result<()> {
        self.serve_with_accept(ingress, acceptor, accepted, stop, || listener.accept())
            .await
    }
    async fn serve_with_accept<A, F>(
        self: Arc<Self>,
        ingress: SocketAddr,
        acceptor: TlsAcceptor,
        accepted: mpsc::Sender<AcceptedSession>,
        stop: Cancellation,
        mut accept: A,
    ) -> io::Result<()>
    where
        A: FnMut() -> F,
        F: std::future::Future<Output = io::Result<(tokio::net::TcpStream, SocketAddr)>>,
    {
        if ingress.port() == 0 || ingress.ip().is_unspecified() || ingress.ip().is_multicast() {
            return Err(rejected());
        }
        // The initial descriptor exists before the first connection is accepted.
        let initialize = { self.descriptor.lock().map_err(|_| failed())?.is_none() };
        if initialize {
            self.rotate_ingress(ingress)?;
        }
        let mut tasks = JoinSet::new();
        // Stops this owner's connection tasks. They are not aborted: an aborted
        // task cannot wait for the request tasks it spawned.
        let closing = Cancellation::default();
        let mut cleanup = tokio::time::interval(Duration::from_millis(50));
        let mut retry_at: Option<Instant> = None;
        let result = loop {
            let waiting_until = retry_at;
            tokio::select! {
                biased;
                _=stop.cancelled()=>break Ok(()),
                _=cleanup.tick()=>self.cleanup(),
                Some(_)=tasks.join_next(), if !tasks.is_empty()=>{},
                _=async move {
                    if let Some(deadline)=waiting_until {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if waiting_until.is_some()=>retry_at=None,
                next=accept(), if retry_at.is_none()=> {
                    let (tcp,peer)=match next {
                        Ok(pair)=>pair,
                        Err(error) if matches!(error.kind(),
                            io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted | io::ErrorKind::WouldBlock)=> {
                            // Cleanup and child completion cannot renew this deadline.
                            retry_at=Some(Instant::now()+Duration::from_millis(50));
                            continue;
                        }
                        Err(error) if resource_accept_errno(&error).is_some()=> {
                            // Fixed-size observations only: no formatting, output,
                            // allocation or new admission work while resources are scarce.
                            self.resource_accept.observe(resource_accept_errno(&error).unwrap());
                            retry_at=Some(Instant::now()+Duration::from_millis(50));
                            continue;
                        }
                        Err(error)=>break Err(error),
                    };
                    if tcp.set_nodelay(true).is_err() {
                        continue;
                    }
                    let Ok(permit)=self.connections.clone().try_acquire_owned() else {continue;};
                    let owner=rand::thread_rng().next_u64();
                    let server=self.clone();let acceptor=acceptor.clone();let accepted=accepted.clone();let closing=closing.clone();
                    tasks.spawn(async move {
                        let _permit=permit;let _owner=ConnectionOwner{server:server.clone(),owner};
                        let mut requests=JoinSet::new();
                        let serving=async {
                            let budget = if server.limits.tcp_rotation.enabled { server.limits.tcp_rotation.byte_limit } else { usize::MAX };
                            let accounting = if server.limits.tcp_rotation.enabled { server.limits.tcp_rotation.accounting } else { crate::TcpRotationAccounting::PerDirection };
                            let wire = crate::RotationIo::with_accounting(tcp, budget, accounting);
                            let credit = server.limits.tcp_rotation.enabled.then(|| wire.budget());
                            let handshake=tokio::time::timeout(server.limits.request_timeout,acceptor.accept(wire)).await;
                            let Ok(Ok(tls))=handshake else{return;};
                            if tls.get_ref().1.alpn_protocol()==Some(b"h2".as_slice()) {
                                let _=server.connection(tls,ingress,owner,peer.ip(),accepted,&mut requests,credit).await;
                            } else if matches!(tls.get_ref().1.alpn_protocol(),Some(b"http/1.1")|None) {
                                let _=tokio::time::timeout(server.limits.request_timeout,server.site_h1(tls)).await;
                            }
                        };
                        tokio::select! {biased;_=closing.cancelled()=>{},_=serving=>{}}
                        // Every exit, the owner's stop included, joins the request
                        // tasks before `_owner` and `_permit` drop.
                        requests.abort_all();
                        while requests.join_next().await.is_some() {}
                    });
                }
            }
        };
        closing.cancel();
        while tasks.join_next().await.is_some() {}
        self.close_rotation_ingress(ingress);
        self.cleanup();
        result
    }
    /// Request tasks go into the connection task's `requests`. It joins them
    /// on every exit, so an error return below cannot leave one running.
    #[allow(clippy::too_many_arguments)]
    async fn connection<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        self: Arc<Self>,
        tls: S,
        ingress: SocketAddr,
        owner: u64,
        peer_ip: IpAddr,
        accepted: mpsc::Sender<AcceptedSession>,
        requests: &mut JoinSet<()>,
        credit: Option<crate::rotation_io::WireBudget>,
    ) -> io::Result<()> {
        let mut builder = h2::server::Builder::new();
        builder
            .max_concurrent_streams(self.limits.in_flight as u32)
            .max_header_list_size(8192);
        let mut connection = tokio::time::timeout(
            self.limits.request_timeout,
            builder.handshake::<_, Bytes>(tls),
        )
        .await
        .map_err(convert)?
        .map_err(convert)?;
        let anonymous_deadline = Instant::now() + self.limits.unauthenticated_timeout;
        let mut check = tokio::time::interval(Duration::from_millis(50));
        let mut requested = false;
        let rotation_deadline =
            Instant::now() + self.limits.request_timeout * 4 + LONG_POLL_HOLD_MAX;
        loop {
            tokio::select! {
                _=check.tick()=> {
                    self.cleanup();
                    if self.limits.tcp_rotation.enabled && Instant::now()>=rotation_deadline {break;}
                    if Instant::now()>=anonymous_deadline && !self.authenticated_owner(owner) {break;}
                }
                Some(_)=requests.join_next(), if !requests.is_empty()=>{},
                request=connection.accept()=> {
                    let Some(request)=request else{break;};let (request,respond)=request.map_err(convert)?;
                    if self.limits.tcp_rotation.enabled && std::mem::replace(&mut requested, true) {
                        drop(respond);
                        continue;
                    }
                    let Ok(permit)=self.requests.clone().try_acquire_owned() else {drop(respond);continue;};
                    if requests.len() >= self.limits.in_flight {
                        drop(respond);
                        continue;
                    }
                    let server=self.clone();let accepted=accepted.clone();let credit=credit.clone();
                    requests.spawn(async move {
                        let _permit=permit;
                        // Every phase keeps request_timeout; only a held empty
                        // POST also waits out its hold. This backstop is the sum.
                        let backstop=server.limits.request_timeout*4+LONG_POLL_HOLD_MAX;
                        let _=tokio::time::timeout(backstop,server.request(request,respond,ingress,owner,peer_ip,accepted,credit)).await;
                    });
                }
            }
        }
        Ok(())
    }
    async fn site_h1<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self,
        mut tls: S,
    ) -> io::Result<()> {
        let mut header = Vec::new();
        let mut byte = [0; 1];
        while header.len() < 8192 && !header.ends_with(b"\r\n\r\n") {
            if tls.read(&mut byte).await? == 0 {
                return Err(rejected());
            }
            header.push(byte[0]);
        }
        let mut root = false;
        let mut head = false;
        if header.ends_with(b"\r\n\r\n") && header.is_ascii() {
            if let Ok(text) = std::str::from_utf8(&header) {
                let mut lines = text[..text.len() - 4].split("\r\n");
                if let Some(first) = lines.next() {
                    let parts: Vec<_> = first.split(' ').collect();
                    if parts.len() == 3 {
                        head = parts[0] == "HEAD";
                        let mut hosts = 0;
                        let mut correct_host = false;
                        let mut clean = true;
                        for line in lines {
                            let Some((name, value)) = line.split_once(':') else {
                                clean = false;
                                continue;
                            };
                            if name.is_empty()
                                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                                || value.bytes().any(|b| b.is_ascii_control())
                            {
                                clean = false;
                            }
                            if name.eq_ignore_ascii_case("host") {
                                hosts += 1;
                                correct_host = value.trim() == self.settings.client.authority;
                            }
                            if name.eq_ignore_ascii_case("transfer-encoding")
                                || name.eq_ignore_ascii_case("content-length")
                                    && value.trim() != "0"
                            {
                                clean = false;
                            }
                        }
                        root = clean
                            && hosts == 1
                            && correct_host
                            && matches!(parts[0], "GET" | "HEAD")
                            && parts[1] == "/"
                            && parts[2] == "HTTP/1.1";
                    }
                }
            }
        }
        let (status, body) = if root {
            ("200 OK", self.settings.site_html.as_bytes())
        } else {
            ("404 Not Found", b"Not found\n".as_slice())
        };
        let response=format!("HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len());
        tls.write_all(response.as_bytes()).await?;
        if !head {
            tls.write_all(body).await?;
        }
        tls.shutdown().await
    }
    fn hold_slot(&self, session: &Arc<Session>) -> Option<HoldSlot> {
        if session.long_poll_held.swap(true, Ordering::AcqRel) {
            return None;
        }
        match self.held_polls.clone().try_acquire_owned() {
            Ok(permit) => Some(HoldSlot {
                session: session.clone(),
                _permit: permit,
            }),
            Err(_) => {
                session.long_poll_held.store(false, Ordering::Release);
                None
            }
        }
    }
}

/// Wait for bytes, an upload, the end of the session or the hold, whichever
/// comes first. The hold is drawn per request in milliseconds.
async fn wait_for_download(session: &Session, epoch: u64) {
    let budget =
        Duration::from_millis(rand::thread_rng().gen_range(
            LONG_POLL_HOLD_MIN.as_millis() as u64..=LONG_POLL_HOLD_MAX.as_millis() as u64,
        ));
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    let deadline = tokio::time::sleep(budget);
    tokio::pin!(deadline);
    loop {
        let notified = session.downloads.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if session.downloads.epoch.load(Ordering::Acquire) != epoch {
            return;
        }
        tokio::select! {
            _ = &mut notified => return,
            _ = &mut deadline => return,
            _ = session.cancellation.cancelled() => return,
            _ = tick.tick() => {
                let last = session
                    .data
                    .lock()
                    .map(|data| data.last_activity)
                    .unwrap_or_else(|_| Instant::now());
                if session.lifetime.expired(last) {
                    return;
                }
            }
        }
    }
}

fn recv_download(data: &mut SessionData, session: &Session) -> io::Result<Option<Download>> {
    if data.output_closed {
        return Ok(None);
    }
    match data.down.try_recv() {
        Ok(download) => Ok(Some(download)),
        Err(mpsc::error::TryRecvError::Empty) => Ok(None),
        Err(mpsc::error::TryRecvError::Disconnected) => {
            session.lifetime.cancel();
            Err(failed())
        }
    }
}

fn attach_download(
    data: &mut SessionData,
    id: [u8; 32],
    sequence: u64,
    download: Download,
) -> Bytes {
    let fin = download.fin;
    data.output_closed |= fin;
    let reply = Reply {
        id,
        sequence,
        fin,
        data: download.data,
    }
    .encode();
    if let Some(cached) = data.recent.back_mut() {
        cached.reply = reply.clone();
    }
    data.previous_reply = reply.clone();
    data.last_activity = Instant::now();
    reply
}
struct ConnectionOwner {
    server: Arc<Server>,
    owner: u64,
}
impl Drop for ConnectionOwner {
    fn drop(&mut self) {
        self.server.remove_owner(self.owner);
    }
}
async fn prepare(
    carrier: DuplexStream,
    mut up: mpsc::Receiver<Upload>,
    down: mpsc::Sender<Download>,
    max: usize,
    ready: Arc<Downloads>,
) {
    let (mut read, mut write) = tokio::io::split(carrier);
    let incoming = async {
        while let Some(upload) = up.recv().await {
            if write.write_all(&upload.data).await.is_err() {
                return;
            }
            if upload.fin {
                let _ = write.shutdown().await;
                return;
            }
        }
    };
    let outgoing = async {
        let mut bytes = vec![0; max];
        loop {
            match read.read(&mut bytes).await {
                Ok(0) => {
                    let _ = down
                        .send(Download {
                            data: Bytes::new(),
                            fin: true,
                        })
                        .await;
                    ready.wake();
                    return;
                }
                Ok(n) => {
                    if down
                        .send(Download {
                            data: Bytes::copy_from_slice(&bytes[..n]),
                            fin: false,
                        })
                        .await
                        .is_err()
                    {
                        return;
                    }
                    ready.wake();
                }
                Err(_) => return,
            }
        }
    };
    tokio::join!(incoming, outgoing);
}

#[cfg(test)]
mod lifetime_tests {
    use super::*;

    fn authenticated() -> AuthenticationHandle {
        authenticated_with_timeout(Duration::from_millis(200))
    }

    fn authenticated_with_timeout(request_timeout: Duration) -> AuthenticationHandle {
        let auth = AuthenticationHandle(Arc::new(Lifetime {
            opened: Instant::now(),
            state: AtomicU8::new(0),
            completed_at_ns: AtomicU64::new(0),
            limits: Limits {
                request_timeout,
                max_lifetime: Duration::from_millis(300),
                ..Limits::default()
            },
        }));
        auth.0.limits.validate().unwrap();
        auth.mark_authenticated().unwrap();
        auth
    }

    #[tokio::test(start_paused = true)]
    async fn fresh_poll_activity_cannot_renew_authenticated_max_age() {
        let auth = authenticated();
        for _ in 0..11 {
            tokio::time::advance(Duration::from_millis(25)).await;
            assert!(!auth.0.expired(Instant::now()));
        }
        tokio::time::advance(Duration::from_millis(24)).await;
        assert!(!auth.0.expired(Instant::now()));
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(auth.0.expired(Instant::now()));
        assert_eq!(auth.0.state.load(Ordering::Acquire), 2);
        assert!(auth.mark_authenticated().is_err());
        assert!(auth.0.expired(Instant::now()));
    }

    #[tokio::test(start_paused = true)]
    async fn fresh_poll_activity_cannot_renew_authenticated_application_drain() {
        let auth = authenticated();
        tokio::time::advance(Duration::from_millis(40)).await;
        auth.0.finished();
        assert_eq!(auth.0.state.load(Ordering::Acquire), 3);
        for _ in 0..7 {
            tokio::time::advance(Duration::from_millis(25)).await;
            assert!(!auth.0.expired(Instant::now()));
        }
        tokio::time::advance(Duration::from_millis(24)).await;
        assert!(!auth.0.expired(Instant::now()));
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(auth.0.opened.elapsed() < auth.0.limits.max_lifetime);
        assert!(auth.0.expired(Instant::now()));
        assert_eq!(auth.0.state.load(Ordering::Acquire), 2);
        assert!(auth.mark_authenticated().is_err());
        assert!(auth.0.expired(Instant::now()));
    }

    #[tokio::test(start_paused = true)]
    async fn application_drain_keeps_full_duration_after_fractional_completion() {
        let auth = authenticated();
        tokio::time::advance(Duration::from_micros(40_500)).await;
        auth.0.finished();
        tokio::time::advance(Duration::from_micros(199_500)).await;
        assert!(
            !auth.0.expired(Instant::now()),
            "drain rounded completion down"
        );
        tokio::time::advance(Duration::from_micros(499)).await;
        assert!(!auth.0.expired(Instant::now()));
        tokio::time::advance(Duration::from_micros(1)).await;
        assert!(auth.0.expired(Instant::now()));
    }

    #[tokio::test(start_paused = true)]
    async fn valid_submillisecond_drain_is_not_zero() {
        let auth = authenticated_with_timeout(Duration::from_micros(500));
        tokio::time::advance(Duration::from_micros(10_250)).await;
        auth.0.finished();
        assert!(
            !auth.0.expired(Instant::now()),
            "valid drain collapsed to zero"
        );
        tokio::time::advance(Duration::from_micros(499)).await;
        assert!(!auth.0.expired(Instant::now()));
        tokio::time::advance(Duration::from_micros(1)).await;
        assert!(auth.0.expired(Instant::now()));
    }
}

#[cfg(test)]
#[path = "server_accept_tests.rs"]
mod accept_tests;

#[cfg(test)]
mod resource_observation_tests {
    use super::*;

    #[test]
    fn fixed_observations_start_absent_count_and_preserve_last_known_code() {
        let observations = ResourceAcceptObservations::default();
        assert_eq!(observations.snapshot(), (0, None));
        observations.observe(24);
        observations.observe(23);
        assert_eq!(observations.snapshot(), (2, Some(23)));
    }

    #[test]
    fn fixed_observations_saturate_without_wrapping_or_losing_last_code() {
        let observations = ResourceAcceptObservations {
            count: AtomicU64::new(u64::MAX - 1),
            last_errno: AtomicI32::new(0),
        };
        observations.observe(24);
        observations.observe(23);
        assert_eq!(observations.snapshot(), (u64::MAX, Some(23)));
    }

    #[test]
    fn unspecified_memory_failure_and_unknown_native_code_are_not_resource_retries() {
        assert_eq!(
            resource_accept_errno(&io::Error::from_raw_os_error(123_456)),
            None
        );
        assert_eq!(
            resource_accept_errno(&io::Error::new(io::ErrorKind::OutOfMemory, "fixture")),
            None
        );
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert_eq!(
            resource_accept_errno(&io::Error::from_raw_os_error(10_024)),
            None
        );
        #[cfg(windows)]
        assert_eq!(
            resource_accept_errno(&io::Error::from_raw_os_error(24)),
            None
        );
    }
}
