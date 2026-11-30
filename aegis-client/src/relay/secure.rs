//! TCP and fixed-target UDP inside an independently authenticated TLS channel.

use aegis_client::prepared_outer_tls::OuterConnector;
use aegis_core::carrier_program::CarrierChannel;
use aegis_core::h2_stream::H2Stream;
use aegis_core::https_bridge::Purpose;
use aegis_core::secure_channel::{self, grpc_io::GrpcIo, OpenRequest};
use aegis_core::RelaySettings;
use aegis_web_carrier::{Client as WebClient, Limits as WebLimits};
use anyhow::Context;
use bytes::{Buf, Bytes};
use std::future::Future;
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::Poll;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

#[cfg(test)]
mod tls_record_sizes;

struct Driver(tokio::task::JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
        // Inside a UDP association the aborted connection task is joined by
        // the association before it reports shutdown.
        super::association_workers::adopt_aborted_task(self.0.abort_handle());
    }
}

const CONNECTION_RUNNING: u8 = 0;
const CONNECTION_FAILED: u8 = 2;
const CONNECTION_RETIRED: u8 = 3;

/// Chrome's `kSSLHandshakeTimeout` (`ssl_connect_job.cc`, `base::Seconds(30)`).
/// This is the ceiling of the inner device handshake, not a silent wait. The
/// deadline moves forward only while the relay sends handshake bytes or ACKs
/// a flight we just sent. With no progress it stays `connect_timeout_ms`.
const INNER_HANDSHAKE_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// Chrome's QUIC crypto deadline (`quiche`, `kMaxTimeForCryptoHandshakeSecs`).
/// The ceiling of the enrolled dial, including the H3 200. A lost Initial is
/// retransmitted on PTO, and those returning bytes extend the dial. Silence
/// does not: the next carrier is tried at `connect_timeout_ms`. TCP and H2
/// keep that timeout for the whole dial.
const QUIC_CRYPTO_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

/// One established outer HTTP/2 connection. Streams clone `sender`; dropping
/// a stream does not abort `driver`. The pool and any live stream share this.
struct SharedOuter {
    /// Dropped first, so the HTTP/2 task is aborted before `sender` is
    /// released. Combined with [`SharedOuter::silence`], the close writes
    /// nothing.
    driver: Driver,
    sender: std::sync::Mutex<h2::client::SendRequest<Bytes>>,
    state: std::sync::Arc<std::sync::atomic::AtomicU8>,
    ping: std::sync::Mutex<Option<h2::PingPong>>,
    monitor: pool_liveness::Monitor,
    /// Streams this side has opened and not yet dropped. Compared with the
    /// server's SETTINGS_MAX_CONCURRENT_STREAMS so a new stream never waits
    /// in h2's `ready` queue.
    active: std::sync::Arc<AtomicUsize>,
    /// h2 refused another POST because this connection is already at its
    /// stream cap. Cleared when a stream ends and a slot may exist again.
    saturated: std::sync::Arc<AtomicBool>,
    /// Last byte the peer sent on this connection. An idle connection older
    /// than [`IDLE_REUSE`] is dropped instead of taking another POST.
    last_recv: std::sync::Arc<std::sync::Mutex<tokio::time::Instant>>,
    /// Set before that drop. The HTTP/2 task may still be polled; writes then
    /// stop at the TLS boundary, so the close sends no GOAWAY and no
    /// close_notify.
    silent: std::sync::Arc<AtomicBool>,
}

/// Decrements [`SharedOuter::active`] when the stream is dropped.
struct StreamPermit {
    active: std::sync::Arc<AtomicUsize>,
    saturated: std::sync::Arc<AtomicBool>,
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
        self.saturated.store(false, Ordering::Release);
    }
}

impl SharedOuter {
    /// The next poll of this connection writes nothing. Called before the
    /// last handle is dropped, so a racing GOAWAY never becomes a TLS record.
    fn silence(&self) {
        self.silent.store(true, Ordering::Release);
    }
}

impl Drop for SharedOuter {
    fn drop(&mut self) {
        // `driver` aborts the HTTP/2 task when the pool and every stream
        // have released this connection. The field is otherwise unread.
        let _kept_until_drop = &self.driver;
    }
}

impl Drop for CarrierDriver {
    fn drop(&mut self) {
        // `permit` returns the stream slot when the flow ends. `admission`
        // records whether this POST saw response headers. Both are otherwise
        // unread; the pool and the one-shot redial read them by method.
        let _kept_until_drop = &self.permit;
        let _kept_admission = &self.admission;
        // The session's own workers end with it. Inside a UDP association the
        // association takes custody here, in the flow's scope: the enrolled
        // QUIC endpoint (closed now, as aborting its driver would) and every
        // web-response pump, flight and HTTP/2 driver task. Outside an
        // association these hand-overs do nothing.
        if let Some(endpoint) = self.quic_endpoint.take() {
            endpoint.close(quinn::VarInt::from_u32(0), b"session ended");
            super::association_workers::adopt_closed_endpoint(&endpoint);
        }
        if let Some(tasks) = self.web_tasks.take() {
            super::association_workers::adopt_web_session(tasks);
        }
    }
}

/// Whether this POST is a later stream on a pooled connection, and whether
/// any HTTP response has arrived. A refusal before that response is one
/// redial on the same carrier, not a switch.
struct StreamAdmission {
    reused: bool,
    headers_seen: std::sync::Arc<AtomicBool>,
}

/// Owner of one outer HTTP/2 carrier connection: its driver task, the
/// optional PING handle used by the failover liveness probe and the
/// connection-level outcome (a failed connection is a carrier failure, not a
/// target or stream close).
pub(crate) struct CarrierDriver {
    task: Option<Driver>,
    /// Pooled outer connection. Dropping the stream must not abort it.
    kept: Option<std::sync::Arc<SharedOuter>>,
    ping: Option<h2::PingPong>,
    state: std::sync::Arc<std::sync::atomic::AtomicU8>,
    /// Enrolled QUIC connection, so the inner handshake can see relay ACKs.
    /// Other carriers leave this empty and count bytes on the byte stream.
    quic: Option<quinn::Connection>,
    /// One counted stream on a pooled connection. Other carriers have none.
    permit: Option<StreamPermit>,
    /// Set for a pooled HTTP/2 stream. Empty for QUIC, WebSocket and enrollment.
    admission: Option<std::sync::Arc<StreamAdmission>>,
    /// The dedicated enrolled QUIC endpoint, owned with this session.
    quic_endpoint: Option<quinn::Endpoint>,
    /// Every task of a web-response attempt: the bootstrap and ingress
    /// HTTP/2 drivers, the pump and its flights.
    web_tasks: Option<aegis_web_carrier::SessionTasks>,
}

impl CarrierDriver {
    fn without_h2_ping(task: Driver) -> Self {
        Self {
            task: Some(task),
            kept: None,
            ping: None,
            state: std::sync::Arc::new(std::sync::atomic::AtomicU8::new(CONNECTION_RUNNING)),
            quic: None,
            permit: None,
            admission: None,
            quic_endpoint: None,
            web_tasks: None,
        }
    }

    fn with_connection_state(
        task: Driver,
        state: std::sync::Arc<std::sync::atomic::AtomicU8>,
    ) -> Self {
        Self {
            task: Some(task),
            kept: None,
            ping: None,
            state,
            quic: None,
            permit: None,
            admission: None,
            quic_endpoint: None,
            web_tasks: None,
        }
    }

    fn from_shared(
        shared: std::sync::Arc<SharedOuter>,
        permit: StreamPermit,
        admission: std::sync::Arc<StreamAdmission>,
    ) -> Self {
        let state = std::sync::Arc::clone(&shared.state);
        Self {
            task: None,
            kept: Some(shared),
            ping: None,
            state,
            quic: None,
            permit: Some(permit),
            admission: Some(admission),
            quic_endpoint: None,
            web_tasks: None,
        }
    }

    /// The pooled connection accepted this POST into h2 and then died before
    /// any response headers. Non-200 and a fresh dial are not this case.
    fn reused_refused_before_headers(&self) -> bool {
        self.admission.as_ref().is_some_and(|admission| {
            admission.reused && !admission.headers_seen.load(Ordering::Acquire)
        })
    }

    fn fail_pooled(&self) {
        self.state.store(CONNECTION_FAILED, Ordering::Release);
    }

    fn with_quic(mut self, connection: quinn::Connection) -> Self {
        self.quic = Some(connection);
        self
    }

    fn with_quic_endpoint(mut self, endpoint: quinn::Endpoint) -> Self {
        self.quic_endpoint = Some(endpoint);
        self
    }

    fn with_web_tasks(mut self, tasks: aegis_web_carrier::SessionTasks) -> Self {
        self.web_tasks = Some(tasks);
        self
    }

    fn take_ping(&mut self) -> Option<h2::PingPong> {
        self.ping.take()
    }

    /// Whether the outer connection itself failed. A session that ended with
    /// an error first gives the driver a short bounded chance to finish.
    async fn connection_failed(&mut self, session_failed: bool) -> bool {
        if session_failed && self.state.load(Ordering::Acquire) == CONNECTION_RUNNING {
            if let Some(task) = self.task.as_mut() {
                let _ =
                    tokio::time::timeout(std::time::Duration::from_millis(100), &mut task.0).await;
            } else {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
        self.state.load(Ordering::Acquire) == CONNECTION_FAILED
    }
}

pub(super) use aegis_client::carrier_session::{
    CarrierUnavailable, DialFailure, OuterHandshakeInterrupted,
};

#[derive(Debug, thiserror::Error)]
#[error("secure carrier session frozen: {}", .0.as_str())]
pub(crate) struct CarrierFrozen(pub(crate) aegis_core::brain::carrier_failover::CarrierSignal);

fn outer_handshake_failure(error: std::io::Error) -> anyhow::Error {
    use std::io::ErrorKind;
    if matches!(
        error.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::UnexpectedEof
            | ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
    ) {
        OuterHandshakeInterrupted::new(error).into()
    } else {
        error.into()
    }
}

/// Retry only before device authentication. Certificate, ECH and identity
/// failures are not retries. See `aegis_client::carrier_session`.
pub(super) fn retryable_pre_auth_failure(error: &anyhow::Error) -> bool {
    matches!(
        aegis_client::carrier_session::classify_carrier_failure(error),
        aegis_core::brain::carrier_failover::CarrierEstablishDecision::Switch(_)
    )
}

pub(super) fn pre_auth_signal(
    error: &anyhow::Error,
) -> Option<aegis_core::brain::carrier_failover::CarrierSignal> {
    aegis_client::carrier_session::switched_signal(error)
}

/// Period PING liveness on the outer carrier of an open session. A PONG
/// slower than the collapse threshold is recorded as throughput collapse; a
/// PING without PONG within the timeout returns the freeze signal so the
/// caller closes the session (it is never replayed). A closed connection
/// stops probing and leaves the session to finish on its own.
async fn watch_liveness(
    mut ping: h2::PingPong,
    policy: super::carrier_failover::Liveness,
    ticket: super::carrier_failover::Ticket,
) -> aegis_core::brain::carrier_failover::CarrierSignal {
    loop {
        tokio::time::sleep(policy.interval).await;
        if let Some(frozen) = pool_liveness::probe(&mut ping, &policy, &ticket).await {
            return frozen;
        }
    }
}

/// Bounded setup marks for the loopback bench. Production builds omit this.
/// Sixty-four names are enough for one establishment; nothing past that is kept.
#[cfg(test)]
pub(crate) mod phase_marks {
    use std::sync::Mutex;
    use std::time::Instant;

    const CAP: usize = 64;
    static START: Mutex<Option<Instant>> = Mutex::new(None);
    static MARKS: Mutex<Vec<(&'static str, u128)>> = Mutex::new(Vec::new());

    tokio::task_local! {
        static EPOCH: u64;
    }

    struct EpochSlot {
        start: Option<Instant>,
        marks: Vec<(&'static str, u128)>,
    }

    /// One establishment's marks. The process-global log is shared by every
    /// carrier test, so a parallel `begin` would erase a flow that is still
    /// being read. A flow that allocates an epoch keeps its own slot.
    static EPOCHS: Mutex<Vec<Option<EpochSlot>>> = Mutex::new(Vec::new());

    pub(crate) fn record(marks: &mut Vec<(&'static str, u128)>, name: &'static str, us: u128) {
        if marks.len() < CAP {
            marks.push((name, us));
        }
    }

    pub(crate) fn alloc_epoch() -> u64 {
        let Ok(mut epochs) = EPOCHS.lock() else {
            return 0;
        };
        epochs.push(Some(EpochSlot {
            start: None,
            marks: Vec::new(),
        }));
        epochs.len() as u64
    }

    pub(crate) async fn within<T>(epoch: u64, fut: impl std::future::Future<Output = T>) -> T {
        EPOCH.scope(epoch, fut).await
    }

    fn epoch_slot(reset: bool, name: Option<&'static str>) {
        let Ok(epoch) = EPOCH.try_with(|epoch| *epoch) else {
            return;
        };
        if epoch == 0 {
            return;
        }
        let Ok(mut epochs) = EPOCHS.lock() else {
            return;
        };
        let Some(slot) = epochs.get_mut(epoch as usize - 1).and_then(Option::as_mut) else {
            return;
        };
        if reset {
            slot.start = Some(Instant::now());
            slot.marks.clear();
            return;
        }
        let (Some(name), Some(start)) = (name, slot.start) else {
            return;
        };
        let us = start.elapsed().as_micros();
        record(&mut slot.marks, name, us);
    }

    pub(crate) fn begin() {
        if let Ok(mut start) = START.lock() {
            *start = Some(Instant::now());
        }
        if let Ok(mut marks) = MARKS.lock() {
            marks.clear();
        }
        epoch_slot(true, None);
    }

    pub(crate) fn clear() {
        if let Ok(mut start) = START.lock() {
            *start = None;
        }
        if let Ok(mut marks) = MARKS.lock() {
            marks.clear();
        }
    }

    pub(crate) fn stamp(name: &'static str) {
        let Some(start) = START.lock().ok().and_then(|guard| *guard) else {
            epoch_slot(false, Some(name));
            return;
        };
        let us = start.elapsed().as_micros();
        if let Ok(mut marks) = MARKS.lock() {
            record(&mut marks, name, us);
        }
        epoch_slot(false, Some(name));
    }

    pub(crate) fn marks() -> Vec<(&'static str, u128)> {
        MARKS.lock().map(|marks| marks.clone()).unwrap_or_default()
    }

    pub(crate) fn take(epoch: u64) -> Vec<(&'static str, u128)> {
        if epoch == 0 {
            return Vec::new();
        }
        EPOCHS
            .lock()
            .ok()
            .and_then(|mut epochs| {
                epochs
                    .get_mut(epoch as usize - 1)
                    .and_then(|slot| slot.take())
            })
            .map(|slot| slot.marks)
            .unwrap_or_default()
    }

    #[test]
    fn record_keeps_sixty_four_marks_in_order() {
        let mut marks = Vec::new();
        for i in 0..100u128 {
            record(&mut marks, "tcp", i);
        }
        assert_eq!(marks.len(), 64);
        assert_eq!(marks[0], ("tcp", 0));
        assert_eq!(marks[63], ("tcp", 63));
        assert!(marks.windows(2).all(|pair| pair[0].1 <= pair[1].1));
    }
}

type SecureStream = tokio_rustls::client::TlsStream<GrpcIo<OuterH2>>;
trait CarrierIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> CarrierIo for T {}
type TrafficCarrier = Box<dyn CarrierIo>;

/// What the relay has sent us, or acknowledged, since the phase began.
/// `kind` changes when the dial moves from raw UDP datagrams to QUIC frames,
/// so those two counters are never compared with each other.
#[derive(Clone, Copy, Debug, Default)]
struct HandshakeSample {
    kind: u8,
    rx_data: u64,
    acks: u64,
    tx_data: u64,
}

/// `connect_timeout` that moves only while the relay is still talking.
/// Bytes (CRYPTO or STREAM, or UDP datagrams before the connection exists)
/// extend it. An ACK extends it only inside one silence window of a flight
/// we sent, the same rule as the H3 drain: a keep-alive PING acknowledgement
/// does not keep a quiet handshake open. `cap` is Chrome's ceiling.
struct ProgressBudget {
    started: tokio::time::Instant,
    deadline: tokio::time::Instant,
    silence: std::time::Duration,
    cap: std::time::Duration,
    last_send: tokio::time::Instant,
    seen: HandshakeSample,
    primed: bool,
}

impl ProgressBudget {
    fn start(
        now: tokio::time::Instant,
        silence: std::time::Duration,
        cap: std::time::Duration,
    ) -> Self {
        let window = silence.min(cap);
        Self {
            started: now,
            deadline: now.checked_add(window).unwrap_or(now),
            silence,
            cap,
            // Already stale, so an ACK does not count until we send a flight.
            last_send: now.checked_sub(silence).unwrap_or(now),
            seen: HandshakeSample::default(),
            primed: false,
        }
    }

    fn prime(&mut self, sample: HandshakeSample) {
        self.seen = sample;
        self.primed = true;
    }

    fn open(&self, now: tokio::time::Instant) -> bool {
        now < self.deadline
    }

    fn slice(&self, now: tokio::time::Instant) -> std::time::Duration {
        self.deadline
            .saturating_duration_since(now)
            .min(std::time::Duration::from_millis(50))
            .max(std::time::Duration::from_millis(1))
    }

    fn observe(&mut self, now: tokio::time::Instant, sample: HandshakeSample) {
        let kind_changed = self.primed && sample.kind != self.seen.kind;
        if sample.tx_data > self.seen.tx_data {
            self.last_send = now;
        }
        let bytes = sample.rx_data > self.seen.rx_data;
        let ack = sample.acks > self.seen.acks
            && now.saturating_duration_since(self.last_send) < self.silence;
        self.seen = sample;
        if kind_changed || bytes || ack {
            self.extend(now);
        }
    }

    fn extend(&mut self, now: tokio::time::Instant) {
        let Some(cap_at) = self.started.checked_add(self.cap) else {
            return;
        };
        let Some(extended) = now.checked_add(self.silence) else {
            return;
        };
        let extended = extended.min(cap_at);
        if extended > self.deadline {
            self.deadline = extended;
        }
    }
}

fn sample_connection(conn: &quinn::Connection) -> HandshakeSample {
    let stats = conn.stats();
    HandshakeSample {
        kind: 1,
        rx_data: stats.frame_rx.crypto.saturating_add(stats.frame_rx.stream),
        acks: stats.frame_rx.acks,
        tx_data: stats.frame_tx.crypto.saturating_add(stats.frame_tx.stream),
    }
}

fn sample_udp(bytes: u64) -> HandshakeSample {
    HandshakeSample {
        kind: 0,
        rx_data: bytes,
        acks: 0,
        tx_data: 0,
    }
}

fn sample_stream(bytes: u64) -> HandshakeSample {
    HandshakeSample {
        kind: 2,
        rx_data: bytes,
        acks: 0,
        tx_data: 0,
    }
}

fn inner_handshake_timeout(elapsed: tokio::time::error::Elapsed) -> anyhow::Error {
    CarrierUnavailable::new(
        anyhow::Error::new(elapsed).context("secure relay establishment timed out"),
    )
    .into()
}

async fn fresh_elapsed() -> tokio::time::error::Elapsed {
    tokio::time::timeout(std::time::Duration::ZERO, std::future::pending::<()>())
        .await
        .expect_err("a zero timeout of a pending future is elapsed")
}

/// Poll `work` until it finishes. Each sample that shows relay progress
/// pushes the deadline by one silence window, and never past `cap`.
///
/// `work` is borrowed, already pinned by the caller. Taken by value, an async
/// fn keeps both its argument and its pinned copy, so the dial was stored
/// twice in every enclosing future and in each debug poll frame up to the
/// 1 MiB Windows main thread (see `progress_wrapper_borrows_its_work`).
async fn wait_for_relay_progress<T, F, S, E>(
    mut work: std::pin::Pin<&mut F>,
    mut sample: S,
    silence: std::time::Duration,
    cap: std::time::Duration,
    on_timeout: E,
) -> anyhow::Result<T>
where
    F: std::future::Future<Output = anyhow::Result<T>>,
    S: FnMut() -> HandshakeSample,
    E: FnOnce(tokio::time::error::Elapsed) -> anyhow::Error,
{
    let mut budget = ProgressBudget::start(tokio::time::Instant::now(), silence, cap);
    budget.prime(sample());
    loop {
        let now = tokio::time::Instant::now();
        if !budget.open(now) {
            return Err(on_timeout(fresh_elapsed().await));
        }
        let pause = budget.slice(now);
        tokio::select! {
            biased;
            result = work.as_mut() => return result,
            _ = tokio::time::sleep(pause) => {}
        }
        let now = tokio::time::Instant::now();
        budget.observe(now, sample());
        if !budget.open(now) {
            return Err(on_timeout(fresh_elapsed().await));
        }
    }
}

/// UDP datagrams received before Quinn will hand us a [`quinn::Connection`].
/// The bytes themselves are not changed.
struct CountingSocket {
    inner: std::sync::Arc<dyn quinn::AsyncUdpSocket>,
    rx_bytes: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl std::fmt::Debug for CountingSocket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CountingSocket")
            .field("rx_bytes", &self.rx_bytes)
            .finish_non_exhaustive()
    }
}

impl quinn::AsyncUdpSocket for CountingSocket {
    fn create_io_poller(self: std::sync::Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        std::sync::Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let ready = self.inner.poll_recv(cx, bufs, meta);
        if let std::task::Poll::Ready(Ok(count)) = ready {
            let bytes: u64 = meta.iter().take(count).map(|item| item.len as u64).sum();
            if bytes > 0 {
                self.rx_bytes
                    .fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
            }
        }
        ready
    }

    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

struct QuicWatch {
    udp_rx: std::sync::Arc<std::sync::atomic::AtomicU64>,
    conn: std::sync::Mutex<Option<quinn::Connection>>,
}

impl QuicWatch {
    fn sample(&self) -> HandshakeSample {
        let connected = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(conn) = connected {
            sample_connection(&conn)
        } else {
            sample_udp(self.udp_rx.load(std::sync::atomic::Ordering::Relaxed))
        }
    }
}

/// Counts bytes the inner handshake reads. TCP has no QUIC ACK counter; a
/// relay that stops sending records is silence.
struct StreamProgress {
    inner: TrafficCarrier,
    rx: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl tokio::io::AsyncRead for StreamProgress {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &result {
            let read = buf.filled().len().saturating_sub(before) as u64;
            if read > 0 {
                self.rx
                    .fetch_add(read, std::sync::atomic::Ordering::Relaxed);
            }
        }
        result
    }
}

impl tokio::io::AsyncWrite for StreamProgress {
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

/// The enrolled QUIC client socket for `peer`: the same bind as the MASQUE
/// paths' `quinn::Endpoint::client(masque::quic_client_bind_addr(peer))`,
/// owned here so that its received bytes can be counted. An IPv4 relay gets
/// an IPv4 socket (a dual-stack one could share the port of live IPv4 relay
/// egress on Darwin); an IPv6 relay keeps quinn's dual-stack IPv6 bind.
fn enrolled_client_socket(peer: std::net::SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    let addr = super::masque::quic_client_bind_addr(peer);
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

/// The enrolled QUIC client endpoint over `udp`: the Chrome-shaped endpoint
/// config, and the bytes received before the handshake completes counted
/// into `rx_bytes` for the progress budget. Like each MASQUE session, each
/// dial binds a fresh socket and its Chrome-class ClientHello is two Initial
/// datagrams, so its handshake flights leave unsegmented (F20 stage 4; see
/// `aegis_core::quic_segment_gate`).
fn enrolled_quic_endpoint_over(
    config: quinn::EndpointConfig,
    udp: std::sync::Arc<dyn quinn::AsyncUdpSocket>,
    runtime: std::sync::Arc<dyn quinn::Runtime>,
    rx_bytes: std::sync::Arc<std::sync::atomic::AtomicU64>,
) -> std::io::Result<quinn::Endpoint> {
    let counting = std::sync::Arc::new(CountingSocket {
        inner: udp,
        rx_bytes,
    });
    quinn::Endpoint::new_with_abstract_socket(
        config,
        None,
        aegis_core::quic_segment_gate::HandshakeSegmentGate::wrap_session(counting),
        runtime,
    )
}

fn explicit_outer_roots(settings: &RelaySettings) -> anyhow::Result<rustls::RootCertStore> {
    let ca_cert = settings
        .ca_cert
        .as_deref()
        .context("explicit outer TLS trust bundle required")?;
    secure_channel::load_trust_roots(ca_cert).context("load explicit outer TLS trust bundle")
}

/// The enrolled outer TLS: only the explicit roots, the pinned ECH policy and
/// the relay's SNI, on the stack `tls_backend` selects (see
/// [`aegis_client::prepared_outer_tls::enrolled_outer_connector`]).
fn explicit_outer_tls(settings: &RelaySettings) -> anyhow::Result<OuterConnector> {
    let roots = explicit_outer_roots(settings)?;
    anyhow::ensure!(
        !roots.is_empty(),
        "explicit outer TLS trust bundle required"
    );
    Ok(aegis_client::prepared_outer_tls::enrolled_outer_connector(settings, roots, false)?.0)
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct OuterPoolKey {
    server: String,
    server_name: String,
    ca_cert: Option<std::path::PathBuf>,
    bridge_authority: Option<String>,
    bridge_path: Option<String>,
    bridge_credential: Option<std::path::PathBuf>,
}

fn outer_pool_key(settings: &RelaySettings) -> OuterPoolKey {
    let bridge = settings.https_bridge.as_ref();
    OuterPoolKey {
        server: settings.server.clone(),
        server_name: settings.server_name.clone(),
        ca_cert: settings.ca_cert.clone(),
        bridge_authority: bridge.map(|bridge| bridge.authority.clone()),
        bridge_path: bridge.map(|bridge| bridge.path(Purpose::Traffic).to_string()),
        bridge_credential: bridge.map(|bridge| bridge.credential_file.clone()),
    }
}

tokio::task_local! {
    static REUSE_OUTER: ();
}

/// Production reuses a live outer connection for later flows. Tests do too
/// only inside [`reuse_outer_scope`], so a fixture that stops its server
/// still sees the connection close when the flow drops.
fn outer_reuse_enabled() -> bool {
    #[cfg(not(test))]
    {
        true
    }
    #[cfg(test)]
    {
        REUSE_OUTER.try_with(|_| ()).is_ok()
    }
}

#[cfg(test)]
pub(super) async fn reuse_outer_scope<F: std::future::Future>(future: F) -> F::Output {
    REUSE_OUTER.scope((), future).await
}

/// Live relay advertises 128 streams and the server default is 32. Four
/// connections cover the macOS profile's 256 flows. A stream past the
/// advertised limit opens another connection; it does not wait in h2.
const OUTER_POOL_CAP: usize = 4;

/// Half of the server's default `read_timeout_ms` (30s). The client does not
/// learn a custom server value. A connection silent longer than this, with no
/// stream still open, is dropped. The drop aborts the local driver and closes
/// the socket; it does not write a PING or GOAWAY.
pub(super) const IDLE_REUSE: std::time::Duration = std::time::Duration::from_millis(15_000);

#[derive(Default)]
struct OuterSet {
    live: Vec<std::sync::Arc<SharedOuter>>,
    inflight: Option<std::sync::Arc<InflightDial>>,
}

struct InflightDial {
    done: AtomicBool,
    notify: tokio::sync::Notify,
}

impl InflightDial {
    fn new() -> Self {
        Self {
            done: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        }
    }

    fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    fn finish(&self) {
        self.done.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            if self.is_done() {
                return;
            }
            notified.await;
        }
    }
}

/// Clears the in-flight dial when the dial task finishes or is cancelled.
struct DialSlot {
    key: OuterPoolKey,
    inflight: std::sync::Arc<InflightDial>,
}

impl Drop for DialSlot {
    fn drop(&mut self) {
        self.inflight.finish();
        let key = self.key.clone();
        let inflight = std::sync::Arc::clone(&self.inflight);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut pool = outer_pool().lock().await;
                let remove = if let Some(set) = pool.get_mut(&key) {
                    if set
                        .inflight
                        .as_ref()
                        .is_some_and(|current| std::sync::Arc::ptr_eq(current, &inflight))
                    {
                        set.inflight = None;
                    }
                    set.live.is_empty() && set.inflight.is_none()
                } else {
                    false
                };
                if remove {
                    pool.remove(&key);
                }
            });
        }
    }
}

enum DialClaim {
    Mine(DialSlot),
    Wait(std::sync::Arc<InflightDial>),
    Full,
}

fn outer_pool() -> &'static tokio::sync::Mutex<std::collections::HashMap<OuterPoolKey, OuterSet>> {
    static POOL: std::sync::LazyLock<
        tokio::sync::Mutex<std::collections::HashMap<OuterPoolKey, OuterSet>>,
    > = std::sync::LazyLock::new(|| tokio::sync::Mutex::new(std::collections::HashMap::new()));
    &POOL
}

fn sweep(set: &mut OuterSet) {
    set.live
        .retain(|conn| conn.state.load(Ordering::Acquire) == CONNECTION_RUNNING);
}

fn advertised_streams(shared: &SharedOuter) -> usize {
    shared
        .sender
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .current_max_send_streams()
}

/// Reserve one stream against the server's advertised limit. h2 reports
/// `usize::MAX` until SETTINGS arrive (and if the peer never advertises a
/// limit). Only one stream is reserved in that state, so a burst cannot sit
/// in h2's queue. The relay always sends a finite limit.
fn try_reserve(shared: &SharedOuter) -> Option<StreamPermit> {
    if shared.state.load(Ordering::Acquire) != CONNECTION_RUNNING {
        return None;
    }
    if shared.saturated.load(Ordering::Acquire) {
        return None;
    }
    let advertised = advertised_streams(shared);
    let mut active = shared.active.load(Ordering::Acquire);
    loop {
        let room = if advertised == usize::MAX {
            active == 0
        } else {
            active < advertised
        };
        if !room {
            return None;
        }
        match shared.active.compare_exchange(
            active,
            active + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                return Some(StreamPermit {
                    active: std::sync::Arc::clone(&shared.active),
                    saturated: std::sync::Arc::clone(&shared.saturated),
                });
            }
            Err(current) => active = current,
        }
    }
}

fn connection_is_idle(shared: &SharedOuter) -> bool {
    if shared.active.load(Ordering::Acquire) != 0 {
        return false;
    }
    let last = shared
        .last_recv
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    last.elapsed() > IDLE_REUSE
}

/// Remove connections that have been silent too long. The caller drops the
/// returned Arcs after releasing the pool lock, which closes them.
fn take_idle(set: &mut OuterSet) -> Vec<std::sync::Arc<SharedOuter>> {
    let mut retired = Vec::new();
    set.live.retain(|conn| {
        if connection_is_idle(conn) {
            conn.silence();
            retired.push(std::sync::Arc::clone(conn));
            false
        } else {
            true
        }
    });
    retired
}

fn take_room(set: &OuterSet) -> Option<(std::sync::Arc<SharedOuter>, StreamPermit)> {
    for conn in &set.live {
        if let Some(permit) = try_reserve(conn) {
            return Some((std::sync::Arc::clone(conn), permit));
        }
    }
    None
}

fn at_advertised_limit(shared: &SharedOuter) -> bool {
    let advertised = advertised_streams(shared);
    advertised != usize::MAX && shared.active.load(Ordering::Acquire) >= advertised
}

fn h2_at_stream_cap(error: &h2::Error) -> bool {
    matches!(
        error.to_string().as_str(),
        "user error: rejected" | "user error: stream ID overflowed"
    )
}

async fn claim_dial(settings: &RelaySettings) -> DialClaim {
    let key = outer_pool_key(settings);
    let mut pool = outer_pool().lock().await;
    let set = pool.entry(key.clone()).or_default();
    sweep(set);
    if let Some(inflight) = set.inflight.clone() {
        if !inflight.is_done() {
            return DialClaim::Wait(inflight);
        }
        set.inflight = None;
    }
    if set.live.len() >= OUTER_POOL_CAP {
        return DialClaim::Full;
    }
    let inflight = std::sync::Arc::new(InflightDial::new());
    set.inflight = Some(std::sync::Arc::clone(&inflight));
    DialClaim::Mine(DialSlot { key, inflight })
}

enum PooledStream {
    Opened(Box<(GrpcIo<OuterH2>, CarrierDriver)>),
    /// The outer connection cannot take another stream. The caller dials.
    Broken,
    /// The server answered this POST and refused it. Not a dead connection.
    Rejected(anyhow::Error),
    /// h2 already has this connection at its stream cap. The connection stays.
    Saturated,
}

/// One gRPC POST. A fresh carrier waits for HTTP 200 before any body byte.
/// A reused carrier writes the body first, so the inner ClientHello leaves
/// in the same flight as HEADERS and the 200 returns with the ServerHello.
pub(crate) struct OuterH2 {
    send: Option<h2::SendStream<Bytes>>,
    pending: Option<Pin<Box<h2::client::ResponseFuture>>>,
    ready: Option<H2Stream>,
    write_reserved: usize,
    /// Set when this stream learns the shared connection can take no more
    /// work. The pool then drops it and the next flow dials.
    state: std::sync::Arc<std::sync::atomic::AtomicU8>,
    /// Any HTTP response, including a non-200, counts. A later refusal is not
    /// a pre-response redial.
    headers_seen: std::sync::Arc<AtomicBool>,
}

impl OuterH2 {
    fn settled(
        stream: H2Stream,
        state: std::sync::Arc<std::sync::atomic::AtomicU8>,
        headers_seen: std::sync::Arc<AtomicBool>,
    ) -> Self {
        Self {
            send: None,
            pending: None,
            ready: Some(stream),
            write_reserved: 0,
            state,
            headers_seen,
        }
    }

    fn early(
        send: h2::SendStream<Bytes>,
        response: h2::client::ResponseFuture,
        state: std::sync::Arc<std::sync::atomic::AtomicU8>,
        headers_seen: std::sync::Arc<AtomicBool>,
    ) -> Self {
        Self {
            send: Some(send),
            pending: Some(Box::pin(response)),
            ready: None,
            write_reserved: 0,
            state,
            headers_seen,
        }
    }

    fn fail_connection(&self) {
        self.state.store(CONNECTION_FAILED, Ordering::Release);
    }

    fn settle(&mut self, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        if self.ready.is_some() {
            return Poll::Ready(Ok(()));
        }
        let Some(pending) = self.pending.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "secure carrier response failed",
            )));
        };
        let response = std::task::ready!(pending.as_mut().poll(cx));
        self.pending = None;
        let response = match response {
            Ok(response) => {
                // Includes non-200. That refusal is the server's answer, not a
                // missed POST, so the caller must not redial it.
                self.headers_seen.store(true, Ordering::Release);
                response
            }
            Err(error) => {
                self.fail_connection();
                return Poll::Ready(Err(io::Error::new(
                    ErrorKind::ConnectionReset,
                    format!("secure carrier response failed: {error}"),
                )));
            }
        };
        #[cfg(test)]
        phase_marks::stamp("headers");
        if response.status() != http::StatusCode::OK {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::ConnectionReset,
                format!("secure carrier rejected with HTTP {}", response.status()),
            )));
        }
        if !response
            .headers()
            .get("content-type")
            .is_some_and(|header| header == "application/grpc")
        {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid secure carrier content type",
            )));
        }
        let Some(send) = self.send.take() else {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "secure carrier response failed",
            )));
        };
        self.ready = Some(H2Stream::new(send, response.into_body()));
        Poll::Ready(Ok(()))
    }

    fn poll_write_early(
        &mut self,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let broken = || {
            Poll::Ready(Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "secure carrier response failed",
            )))
        };
        if self.write_reserved < buf.len() {
            {
                let Some(send) = self.send.as_mut() else {
                    return broken();
                };
                send.reserve_capacity(buf.len());
            }
            self.write_reserved = buf.len();
        }
        let Some(available) = self.send.as_mut().map(|send| send.capacity()) else {
            return broken();
        };
        let granted = if available > 0 {
            available
        } else {
            let polled = {
                let Some(send) = self.send.as_mut() else {
                    return broken();
                };
                std::task::ready!(send.poll_capacity(cx))
            };
            match polled {
                None => {
                    self.write_reserved = 0;
                    self.fail_connection();
                    return Poll::Ready(Err(io::Error::new(
                        ErrorKind::BrokenPipe,
                        "h2 stream closed while writing",
                    )));
                }
                Some(Err(error)) => {
                    self.write_reserved = 0;
                    self.fail_connection();
                    return Poll::Ready(Err(io::Error::new(ErrorKind::BrokenPipe, error)));
                }
                Some(Ok(granted)) => granted,
            }
        };
        let take = granted.min(buf.len());
        if take == 0 {
            return Poll::Pending;
        }
        self.write_reserved = self.write_reserved.saturating_sub(take);
        let queued = {
            let Some(send) = self.send.as_mut() else {
                return broken();
            };
            send.send_data(Bytes::copy_from_slice(&buf[..take]), false)
        };
        if let Err(error) = queued {
            self.fail_connection();
            return Poll::Ready(Err(io::Error::new(ErrorKind::BrokenPipe, error)));
        }
        Poll::Ready(Ok(take))
    }
}

impl AsyncRead for OuterH2 {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.settle(cx))?;
        let Some(ready) = this.ready.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "secure carrier response failed",
            )));
        };
        Pin::new(ready).poll_read(cx, buf)
    }
}

impl AsyncWrite for OuterH2 {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(ready) = this.ready.as_mut() {
            return Pin::new(ready).poll_write(cx, buf);
        }
        this.poll_write_early(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(ready) = this.ready.as_mut() {
            return Pin::new(ready).poll_flush(cx);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(ready) = this.ready.as_mut() {
            return Pin::new(ready).poll_shutdown(cx);
        }
        let send_result = match this.send.as_mut() {
            Some(send) => send.send_data(Bytes::new(), true),
            None => {
                return Poll::Ready(Err(io::Error::new(
                    ErrorKind::BrokenPipe,
                    "secure carrier response failed",
                )));
            }
        };
        if let Err(error) = send_result {
            this.fail_connection();
            return Poll::Ready(Err(io::Error::new(ErrorKind::BrokenPipe, error)));
        }
        Poll::Ready(Ok(()))
    }
}

fn carried_outer_response_error(error: io::Error) -> anyhow::Error {
    let text = format!("{error:?}");
    if text.contains("secure carrier rejected with HTTP")
        || text.contains("invalid secure carrier content type")
        || text.contains("secure carrier response failed")
    {
        CarrierUnavailable::new(anyhow::Error::from(error)).into()
    } else {
        anyhow::Error::from(error)
    }
}

async fn open_h2_stream(
    shared: &std::sync::Arc<SharedOuter>,
    request: http::Request<()>,
    write_before_response: bool,
    permit: StreamPermit,
) -> PooledStream {
    if shared.state.load(Ordering::Acquire) != CONNECTION_RUNNING {
        return PooledStream::Broken;
    }
    let mut send = shared
        .sender
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    // Never `ready().await`: that waits until some other stream ends. A POST
    // the connection cannot accept is a miss, and the caller dials.
    let (response, body) = match send.send_request(request, false) {
        Ok(opened) => opened,
        Err(error) if h2_at_stream_cap(&error) => {
            drop(permit);
            shared.saturated.store(true, Ordering::Release);
            return PooledStream::Saturated;
        }
        Err(_) => {
            shared.state.store(CONNECTION_FAILED, Ordering::Release);
            return PooledStream::Broken;
        }
    };
    let headers_seen = std::sync::Arc::new(AtomicBool::new(false));
    let admission = std::sync::Arc::new(StreamAdmission {
        reused: write_before_response,
        headers_seen: std::sync::Arc::clone(&headers_seen),
    });
    if write_before_response {
        let driver = CarrierDriver::from_shared(
            std::sync::Arc::clone(shared),
            permit,
            std::sync::Arc::clone(&admission),
        );
        return PooledStream::Opened(Box::new((
            GrpcIo::new(OuterH2::early(
                body,
                response,
                shared.state.clone(),
                headers_seen,
            )),
            driver,
        )));
    }
    let response = match response.await {
        Ok(response) => {
            admission.headers_seen.store(true, Ordering::Release);
            response
        }
        Err(_) => {
            shared.state.store(CONNECTION_FAILED, Ordering::Release);
            return PooledStream::Broken;
        }
    };
    #[cfg(test)]
    phase_marks::stamp("headers");
    if response.status() != http::StatusCode::OK {
        return PooledStream::Rejected(anyhow::anyhow!(
            "secure carrier rejected with HTTP {}",
            response.status()
        ));
    }
    if !response
        .headers()
        .get("content-type")
        .is_some_and(|header| header == "application/grpc")
    {
        return PooledStream::Rejected(anyhow::anyhow!("invalid secure carrier content type"));
    }
    let driver = CarrierDriver::from_shared(std::sync::Arc::clone(shared), permit, admission);
    PooledStream::Opened(Box::new((
        GrpcIo::new(OuterH2::settled(
            H2Stream::new(body, response.into_body()),
            shared.state.clone(),
            headers_seen,
        )),
        driver,
    )))
}

async fn reuse_outer(
    settings: &RelaySettings,
    connector: OuterConnector,
    request: http::Request<()>,
) -> anyhow::Result<Option<(GrpcIo<OuterH2>, CarrierDriver)>> {
    if !outer_reuse_enabled() {
        return Ok(None);
    }
    let key = outer_pool_key(settings);
    loop {
        enum Next {
            Room(std::sync::Arc<SharedOuter>, StreamPermit),
            Wait(std::sync::Arc<InflightDial>),
            Miss,
            Again,
        }
        let (next, retired) = {
            let mut pool = outer_pool().lock().await;
            let Some(set) = pool.get_mut(&key) else {
                return Ok(None);
            };
            sweep(set);
            let retired = take_idle(set);
            let next = if let Some((shared, permit)) = take_room(set) {
                Next::Room(shared, permit)
            } else if let Some(inflight) = set.inflight.clone() {
                if inflight.is_done() {
                    set.inflight = None;
                    Next::Again
                } else {
                    Next::Wait(inflight)
                }
            } else {
                Next::Miss
            };
            (next, retired)
        };
        // Close idle sockets only after the pool lock is released.
        drop(retired);
        match next {
            Next::Miss => return Ok(None),
            Next::Again => continue,
            Next::Wait(inflight) => inflight.wait().await,
            Next::Room(shared, permit) => {
                match open_h2_stream(&shared, request.clone(), true, permit).await {
                    PooledStream::Opened(opened) => {
                        if at_advertised_limit(&shared) {
                            schedule_warm(settings, connector.clone()).await;
                        }
                        return Ok(Some(*opened));
                    }
                    PooledStream::Broken | PooledStream::Saturated => {}
                    PooledStream::Rejected(error) => return Err(error),
                }
            }
        }
    }
}

async fn remember_outer(settings: &RelaySettings, shared: std::sync::Arc<SharedOuter>) {
    // Callers already decided reuse is on. A warm dial runs in `tokio::spawn`,
    // which does not inherit the test task-local, so this must not consult it.
    if shared.state.load(Ordering::Acquire) != CONNECTION_RUNNING {
        return;
    }
    let key = outer_pool_key(settings);
    let mut pool = outer_pool().lock().await;
    let set = pool.entry(key).or_default();
    sweep(set);
    if set
        .live
        .iter()
        .any(|current| std::sync::Arc::ptr_eq(current, &shared))
    {
        return;
    }
    if set.live.len() >= OUTER_POOL_CAP {
        return;
    }
    set.live.push(shared);
}

/// The connection just took its last advertised stream. Dial the next one
/// now so a later flow finds it already up instead of queueing.
async fn schedule_warm(settings: &RelaySettings, connector: OuterConnector) {
    if !outer_reuse_enabled() {
        return;
    }
    let DialClaim::Mine(slot) = claim_dial(settings).await else {
        return;
    };
    let settings = settings.clone();
    tokio::spawn(async move {
        let marker = AtomicBool::new(false);
        if let Ok(shared) = establish_shared(&settings, connector, &marker).await {
            remember_outer(&settings, shared).await;
        }
        drop(slot);
    });
}

/// Counts bytes the peer sends. Idle retirement reads that instant. Once
/// [`RecvMark::silent`] is set, nothing further is written: dropping the
/// HTTP/2 task must not emit a GOAWAY or a TLS close_notify.
struct RecvMark<IO> {
    inner: IO,
    last_recv: std::sync::Arc<std::sync::Mutex<tokio::time::Instant>>,
    silent: std::sync::Arc<AtomicBool>,
}

fn idle_close_error() -> io::Error {
    io::Error::new(ErrorKind::BrokenPipe, "idle carrier closed")
}

impl<IO> AsyncRead for RecvMark<IO>
where
    IO: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            *this
                .last_recv
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = tokio::time::Instant::now();
        }
        result
    }
}

impl<IO> AsyncWrite for RecvMark<IO>
where
    IO: AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.silent.load(Ordering::Acquire) {
            return Poll::Ready(Err(idle_close_error()));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.silent.load(Ordering::Acquire) {
            return Poll::Ready(Err(idle_close_error()));
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.silent.load(Ordering::Acquire) {
            return Poll::Ready(Err(idle_close_error()));
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

async fn establish_shared(
    settings: &RelaySettings,
    connector: OuterConnector,
    tcp_established: &AtomicBool,
) -> anyhow::Result<std::sync::Arc<SharedOuter>> {
    let tcp = super::geneva_outer::connect(settings)
        .await
        .map_err(DialFailure::new)?;
    tcp_established.store(true, Ordering::Relaxed);
    #[cfg(test)]
    {
        phase_marks::stamp(if tcp.nodelay().unwrap_or(false) {
            "nodelay_on"
        } else {
            "nodelay_off"
        });
        phase_marks::stamp("tcp");
    }
    let authority = super::relay_transport_authority(settings)?;
    #[cfg(test)]
    let tcp = tls_record_sizes::Tap::new(tcp);
    let tls = match connector
        .connect(authority.tls_server_name.clone(), tcp)
        .await
    {
        Ok(tls) => tls,
        Err(error) => {
            use aegis_client::ech_policy::{record_rejection, EchRejection};
            // A rotated CDN ECH key: the edge authenticated the pinned public
            // name and returned retry configs. Nothing but the outer
            // ClientHello was sent. Redial exactly once with the admitted
            // configs; a second rejection fails closed and clears them.
            if record_rejection(settings, &error) != EchRejection::RetryAdmitted {
                return Err(outer_handshake_failure(error));
            }
            let connector = explicit_outer_tls(settings)?;
            let tcp = super::geneva_outer::connect(settings)
                .await
                .map_err(DialFailure::new)?;
            #[cfg(test)]
            let tcp = tls_record_sizes::Tap::new(tcp);
            match connector.connect(authority.tls_server_name, tcp).await {
                Ok(tls) => tls,
                Err(error) => {
                    aegis_client::ech_policy::forget_rotation(settings);
                    return Err(outer_handshake_failure(error)
                        .context("required ECH retry with rotated configs failed"));
                }
            }
        }
    };
    super::tls_backend::require_accepted_ech(settings, tls.ech_status())?;
    #[cfg(test)]
    tls.get_io().mark_handshake()?;
    #[cfg(test)]
    phase_marks::stamp("tls");
    let alpn_h2 = tls.alpn_protocol() == Some(b"h2");
    let last_recv = std::sync::Arc::new(std::sync::Mutex::new(tokio::time::Instant::now()));
    let silent = std::sync::Arc::new(AtomicBool::new(false));
    let tls = RecvMark {
        inner: tls,
        last_recv: std::sync::Arc::clone(&last_recv),
        silent: std::sync::Arc::clone(&silent),
    };
    async {
        anyhow::ensure!(alpn_h2, "secure carrier requires HTTP/2");
        let (client, mut connection) = carrier_h2_builder_for_settings(settings)?
            .handshake(tls)
            .await?;
        #[cfg(test)]
        phase_marks::stamp("h2");
        let ping = connection.ping_pong();
        let state = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(CONNECTION_RUNNING));
        let observed = state.clone();
        let driver = Driver(tokio::spawn(async move {
            let outcome = if connection.await.is_ok() {
                1
            } else {
                CONNECTION_FAILED
            };
            observed.store(outcome, Ordering::Release);
        }));
        Ok(std::sync::Arc::new(SharedOuter {
            sender: std::sync::Mutex::new(client),
            state,
            ping: std::sync::Mutex::new(ping),
            monitor: pool_liveness::Monitor::default(),
            driver,
            active: std::sync::Arc::new(AtomicUsize::new(0)),
            saturated: std::sync::Arc::new(AtomicBool::new(false)),
            last_recv,
            silent,
        }))
    }
    .await
    .map_err(|error: anyhow::Error| CarrierUnavailable::new(error).into())
}

/// Open only the public H2/gRPC carrier. No device identity, invitation or
/// target OpenRequest is sent here. Callers retain their existing total timeout
/// and TCP-establishment marker so authentication failures are not replayed.
/// A later traffic flow reuses this connection and opens another POST; the
/// SETTINGS and ClientHello of the connection are not sent again. When the
/// server's stream limit is already taken, the next flow dials another
/// connection under the same key, up to [`OUTER_POOL_CAP`], and does not wait
/// for a stream to end.
async fn outer_grpc(
    settings: &RelaySettings,
    connector: OuterConnector,
    tcp_established: &AtomicBool,
    purpose: Purpose,
) -> anyhow::Result<(GrpcIo<OuterH2>, CarrierDriver)> {
    super::check_browser_profile_attempt(settings, aegis_core::TunnelTransportFamily::GrpcStream)?;
    // Local gate policy and credential errors are terminal, never a retryable
    // carrier outage. No socket exists until this validation has completed.
    let credential = if let Some(bridge) = &settings.https_bridge {
        bridge
            .validate_authority(&settings.server_name)
            .map_err(|_| anyhow::anyhow!("HTTPS bridge policy rejected"))?;
        aegis_client::credential_path_policy::validate_https_bridge_credential_file(bridge)?;
        Some(
            bridge
                .load_credential()
                .map_err(|_| anyhow::anyhow!("HTTPS bridge credential rejected"))?,
        )
    } else {
        None
    };
    let request = aegis_client::prepared_outer_tls::h2_carrier_request_from_held(
        settings,
        credential.as_ref(),
        purpose,
    )?;
    if purpose == Purpose::Traffic && outer_reuse_enabled() {
        loop {
            if let Some(opened) = reuse_outer(settings, connector.clone(), request.clone()).await? {
                tcp_established.store(true, Ordering::Relaxed);
                return Ok(opened);
            }
            match claim_dial(settings).await {
                DialClaim::Wait(inflight) => inflight.wait().await,
                DialClaim::Full => {
                    return Err(CarrierUnavailable::new(anyhow::anyhow!(
                        "outer http/2 pool has no stream slot"
                    ))
                    .into());
                }
                DialClaim::Mine(slot) => {
                    let shared =
                        establish_shared(settings, connector.clone(), tcp_established).await?;
                    let Some(permit) = try_reserve(&shared) else {
                        return Err(CarrierUnavailable::new(anyhow::anyhow!(
                            "secure carrier connection closed before the stream"
                        ))
                        .into());
                    };
                    let opened = match open_h2_stream(&shared, request, false, permit).await {
                        PooledStream::Opened(opened) => *opened,
                        PooledStream::Broken | PooledStream::Saturated => {
                            return Err(CarrierUnavailable::new(anyhow::anyhow!(
                                "secure carrier connection closed before the stream"
                            ))
                            .into());
                        }
                        PooledStream::Rejected(error) => {
                            return Err(CarrierUnavailable::new(error).into());
                        }
                    };
                    remember_outer(settings, std::sync::Arc::clone(&shared)).await;
                    drop(slot);
                    if at_advertised_limit(&shared) {
                        schedule_warm(settings, connector).await;
                    }
                    return Ok(opened);
                }
            }
        }
    }
    let shared = establish_shared(settings, connector, tcp_established).await?;
    let Some(permit) = try_reserve(&shared) else {
        return Err(CarrierUnavailable::new(anyhow::anyhow!(
            "secure carrier connection closed before the stream"
        ))
        .into());
    };
    match open_h2_stream(&shared, request, false, permit).await {
        PooledStream::Opened(opened) => Ok(*opened),
        PooledStream::Broken | PooledStream::Saturated => Err(CarrierUnavailable::new(
            anyhow::anyhow!("secure carrier connection closed before the stream"),
        )
        .into()),
        PooledStream::Rejected(error) => Err(CarrierUnavailable::new(error).into()),
    }
}

/// gRPC-shaped secure carrier. Chrome's SETTINGS and connection window, so
/// the peer is not held to h2's default 64 KiB receive window, and the fetch
/// POST HEADERS priority of the plain gRPC carrier: the same POST shape. Its
/// send buffer is the server's 1 MiB tunnel grant
/// ([`aegis_client::prepared_outer_tls::SECURE_CARRIER_SEND_BUFFER`]).
#[cfg(test)]
pub(super) fn carrier_h2_builder() -> h2::client::Builder {
    aegis_client::prepared_outer_tls::secure_carrier_h2_builder()
}

fn carrier_h2_builder_for_settings(
    settings: &RelaySettings,
) -> anyhow::Result<h2::client::Builder> {
    let profile =
        aegis_chrome_profile::profile_for_selection(settings.browser_profile_id.as_deref())
            .map_err(anyhow::Error::msg)?;
    Ok(aegis_client::prepared_outer_tls::secure_carrier_h2_builder_for(profile))
}

/// RFC 8441 extended CONNECT has no measured Chrome HEADERS weight, so the
/// secure WebSocket handshake writes no PRIORITY flag, like websocket.rs.
/// The fetch POST weight belongs to the gRPC POST shape only.
#[cfg(test)]
pub(super) fn secure_ws_h2_builder() -> h2::client::Builder {
    super::surface::chrome_like_h2_extended_connect_builder()
}

fn secure_ws_h2_builder_for_settings(
    settings: &RelaySettings,
) -> anyhow::Result<h2::client::Builder> {
    super::surface::chrome_like_h2_extended_connect_builder_for_settings(settings)
}

/// Dedicated RFC 8441 route. Binary frames carry the original device TLS
/// protocol; no legacy WebSocket token or target request enters this path.
async fn outer_secure_ws(
    settings: &RelaySettings,
    connector: OuterConnector,
    tcp_established: &AtomicBool,
) -> anyhow::Result<(TrafficCarrier, Driver)> {
    anyhow::ensure!(
        settings.https_bridge.is_none(),
        "secure websocket cannot use bridge credential"
    );
    let tcp = super::geneva_outer::connect(settings)
        .await
        .map_err(DialFailure::new)?;
    tcp_established.store(true, Ordering::Relaxed);
    let authority = super::relay_transport_authority(settings)?;
    let tls = connector.connect(authority.tls_server_name, tcp).await?;
    super::tls_backend::require_accepted_ech(settings, tls.ech_status())?;
    async {
        anyhow::ensure!(
            tls.alpn_protocol() == Some(b"h2"),
            "secure websocket requires HTTP/2"
        );
        let (mut client, connection) = secure_ws_h2_builder_for_settings(settings)?
            .handshake(tls)
            .await?;
        let driver = Driver(super::association_workers::spawn_in_scope(async move {
            let _ = connection.await;
        }));
        let mut request = http::Request::builder()
            .method(http::Method::CONNECT)
            .header(http::header::SEC_WEBSOCKET_VERSION, "13")
            .uri(format!(
                "https://{}{}",
                super::format_authority_host(&authority.authority_host),
                aegis_core::carrier_program::SECURE_WS_PATH
            ))
            .body(())?;
        request
            .extensions_mut()
            .insert(h2::ext::Protocol::from("websocket"));
        let (response, send) = client.send_request(request, false)?;
        let response = response.await?;
        anyhow::ensure!(
            response.status() == http::StatusCode::OK,
            "secure websocket carrier unavailable"
        );
        let stream = H2Stream::new(send, response.into_body());
        let ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            stream,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            Some(aegis_core::ws_io::bounded_config()),
        )
        .await;
        Ok((
            Box::new(aegis_core::ws_io::WsIo::new(ws)) as TrafficCarrier,
            driver,
        ))
    }
    .await
    .map_err(|error: anyhow::Error| CarrierUnavailable::new(error).into())
}

/// A web-response bootstrap or ingress failure. An outer TLS refusal
/// (certificate, alert, ECH) is `InvalidData`. A descriptor that breaks its
/// signed policy or identity is [`aegis_web_carrier::DescriptorPolicy`].
/// Both stop the session. A carrier that ended or never answered is
/// [`CarrierUnavailable`] and may try the next carrier.
fn web_response_unavailable(error: std::io::Error) -> anyhow::Error {
    if error.kind() == std::io::ErrorKind::InvalidData {
        return anyhow::Error::new(error).context("web-response outer TLS refused");
    }
    if aegis_web_carrier::is_descriptor_policy(&error) {
        return anyhow::Error::new(error).context("web-response descriptor identity refused");
    }
    CarrierUnavailable::new(error.into()).into()
}

/// Custody of every task of one web-response attempt from before its first
/// dial: the bootstrap and ingress HTTP/2 drivers, then the opened stream's
/// pump and flights. Whatever ends the attempt before its `CarrierDriver`
/// exists (a failed bootstrap or OPEN, a refused descriptor, cancellation of
/// the flow, a panic) drops this guard, which hands those tasks to the UDP
/// association exactly as the driver does after a successful open.
struct WebAttemptTasks {
    tasks: aegis_web_carrier::SessionTasks,
    handed_over: bool,
}

impl WebAttemptTasks {
    fn new() -> Self {
        Self {
            tasks: aegis_web_carrier::SessionTasks::default(),
            handed_over: false,
        }
    }

    /// The opened session's `CarrierDriver` takes custody.
    fn into_session(mut self) -> aegis_web_carrier::SessionTasks {
        self.handed_over = true;
        self.tasks.clone()
    }
}

impl Drop for WebAttemptTasks {
    fn drop(&mut self) {
        if !self.handed_over {
            super::association_workers::adopt_web_session(self.tasks.clone());
        }
    }
}

/// The signed bootstrap route returns an ingress descriptor. Its admission
/// key is read from the protected identity sidecar before any network access;
/// the descriptor may redirect only to a signed IP, then inner device TLS
/// still authenticates and opens the target exactly once.
async fn outer_web_response(
    settings: &RelaySettings,
    connector: OuterConnector,
    tcp_established: &AtomicBool,
) -> anyhow::Result<(TrafficCarrier, CarrierDriver)> {
    super::check_browser_profile_attempt(settings, aegis_core::TunnelTransportFamily::GrpcStream)?;
    // Resolve only from the immutable authenticated capability. The endpoint
    // selector deliberately erased carrier_program from this one-attempt
    // config; reopening a local declaration here would permit a downgrade.
    let fetch = aegis_client::browser_profile_admission::fetch_post_for_attempt(settings)
        .map_err(anyhow::Error::msg)?;
    let private = settings
        .web_response
        .as_ref()
        .context("web-response sidecar missing")?;
    let identity = settings
        .inner_tls
        .as_ref()
        .context("device identity missing")?;
    let credential =
        aegis_client::device_web_response::credential(private, &identity.key, &identity.cert)?;
    let web = aegis_client::device_web_response::client_settings(private);
    web.validate()
        .map_err(|_| anyhow::anyhow!("web-response policy rejected"))?;
    anyhow::ensure!(
        settings.server_name == private.authority,
        "web-response authority differs"
    );
    let bootstrap: std::net::SocketAddr = settings
        .server
        .parse()
        .context("web-response bootstrap must be numeric")?;
    anyhow::ensure!(
        bootstrap.port() != 0 && !bootstrap.ip().is_unspecified() && !bootstrap.ip().is_multicast(),
        "web-response bootstrap rejected"
    );
    // The carrier operator chooses the request window (2..=16) and the
    // descriptor repeats it; every client follows it, the NE included.
    let limits = WebLimits::default();
    #[cfg(not(test))]
    let connector = aegis_web_carrier::Connector::from(connector);
    #[cfg(test)]
    let connector = tests::web_connector(connector);
    // Bootstrap and ingress count every task in one caller-owned set before
    // the first dial, so no exit of this attempt leaves one unowned.
    let attempt = WebAttemptTasks::new();
    tcp_established.store(true, Ordering::Relaxed);
    // A signed finite fetch route and the legacy route share the attempt's
    // caller-owned tasks from the first dial (finding 47); the fetch route
    // never falls back to the legacy POST.
    let descriptor = match &fetch {
        Some(contract) => {
            WebClient::discover_fetch_with_tasks(
                connector.clone(),
                bootstrap,
                &web,
                &credential,
                &limits,
                contract,
                &attempt.tasks,
            )
            .await
        }
        None => {
            WebClient::discover_with_tasks(
                connector.clone(),
                bootstrap,
                &web,
                &credential,
                &limits,
                &attempt.tasks,
            )
            .await
        }
    }
    .map_err(web_response_unavailable)?;
    #[cfg(test)]
    phase_marks::stamp("descriptor");
    anyhow::ensure!(
        private
            .allowed_ingress_ips
            .contains(&descriptor.ingress.ip()),
        "web-response descriptor ingress not signed"
    );
    super::check_browser_profile_attempt(settings, aegis_core::TunnelTransportFamily::GrpcStream)?;
    let stream = match &fetch {
        Some(contract) => {
            WebClient::connect_fetch_with_tasks(
                connector,
                &web,
                descriptor,
                credential,
                limits,
                contract,
                &attempt.tasks,
            )
            .await
        }
        None => {
            WebClient::connect_with_tasks(
                connector,
                &web,
                descriptor,
                credential,
                limits,
                &attempt.tasks,
            )
            .await
        }
    }
    .map_err(web_response_unavailable)?;
    #[cfg(test)]
    phase_marks::stamp("web_connect");
    let mut failure = stream.carrier_failure();
    let state = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(CONNECTION_RUNNING));
    let observed = state.clone();
    let task = Driver(super::association_workers::spawn_in_scope(async move {
        loop {
            if *failure.borrow_and_update() {
                observed.store(CONNECTION_FAILED, Ordering::Release);
                return;
            }
            if failure.changed().await.is_err() {
                return;
            }
        }
    }));
    // The stream's own session tasks are the attempt's (bootstrap included).
    Ok((
        Box::new(stream),
        CarrierDriver::with_connection_state(task, state).with_web_tasks(attempt.into_session()),
    ))
}

/// The enrolled QUIC handshake failed. A TLS refusal raised by this client
/// stops the session like an outer TLS certificate or ECH refusal on TCP. A
/// lost, refused or timed-out handshake, and a close or a malformed message
/// before the peer is authenticated, is a dial failure that may try the next
/// carrier.
fn enrolled_quic_connect_failure(error: quinn::ConnectionError, chrome: bool) -> anyhow::Error {
    #[cfg(feature = "chrome-like-quic")]
    if chrome {
        if let Some(refusal) = aegis_client::chrome_enrolled_quic::refusal(&error) {
            return anyhow::Error::new(refusal)
                .context(format!("enrolled QUIC TLS refused: {error}"));
        }
    }
    let _ = chrome;
    if aegis_client::enrolled_quic_failure::tls_refused_here(&error) {
        return anyhow::Error::new(error).context("enrolled QUIC TLS refused");
    }
    DialFailure::quic(error).into()
}

/// The enrolled QUIC outer TLS is the device identity, and its 1-RTT close
/// cannot be forged on path. When the authenticated server closes the
/// connection before its 200 (an unlisted or revoked device is closed
/// without a reason, by design) or TLS refuses after the handshake, the
/// session stops. A connection lost or reset in that window stays a carrier
/// outage that may try the next carrier.
fn enrolled_quic_unavailable(conn: &quinn::Connection, error: anyhow::Error) -> anyhow::Error {
    match conn.close_reason() {
        Some(
            quinn::ConnectionError::ApplicationClosed(_)
            | quinn::ConnectionError::ConnectionClosed(_),
        ) => error.context("enrolled QUIC server refused this device"),
        Some(reason) if aegis_client::enrolled_quic_failure::tls_refused_here(&reason) => {
            error.context("enrolled QUIC TLS refused")
        }
        _ => CarrierUnavailable::new(error).into(),
    }
}

/// Direct H3 CONNECT carries opaque enrolled TLS bytes. No legacy MASQUE
/// credential or target address is sent in the outer request.
///
/// `budget` is `(connect_timeout, Chrome crypto ceiling)`. `None` leaves the
/// caller's absolute deadline in charge (an endpoint or Liu ticket).
async fn outer_enrolled_quic(
    settings: &RelaySettings,
    established: &AtomicBool,
    budget: Option<(std::time::Duration, std::time::Duration)>,
) -> anyhow::Result<(TrafficCarrier, CarrierDriver)> {
    let watch = std::sync::Arc::new(QuicWatch {
        udp_rx: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        conn: std::sync::Mutex::new(None),
    });
    let opening = dial_enrolled_quic(settings, established, std::sync::Arc::clone(&watch));
    tokio::pin!(opening);
    if let Some((silence, cap)) = budget {
        wait_for_relay_progress(
            opening,
            || watch.sample(),
            silence,
            cap,
            |elapsed| {
                if established.load(Ordering::Relaxed) {
                    CarrierUnavailable::new(anyhow::Error::new(elapsed)).into()
                } else {
                    let _ = elapsed;
                    DialFailure::quic(quinn::ConnectionError::TimedOut).into()
                }
            },
        )
        .await
    } else {
        opening.await
    }
}

async fn dial_enrolled_quic(
    settings: &RelaySettings,
    established: &AtomicBool,
    watch: std::sync::Arc<QuicWatch>,
) -> anyhow::Result<(TrafficCarrier, CarrierDriver)> {
    super::check_browser_profile_attempt(
        settings,
        aegis_core::TunnelTransportFamily::MasqueDerived,
    )?;
    let authority = super::transport_authority_for_host(&settings.server_name, "server_name")?;
    let mut config = super::masque_crypto::enrolled_h3_client_config(settings, &authority)?;
    config.transport_config(super::masque::masque_transport_config(settings, None)?);
    let peer: std::net::SocketAddr = settings.server.parse().context("signed QUIC socket")?;
    let runtime: std::sync::Arc<dyn quinn::Runtime> = std::sync::Arc::new(quinn::TokioRuntime);
    let udp = runtime.wrap_udp_socket(enrolled_client_socket(peer)?)?;
    // The signed catalog selects the endpoint recipe (composite); the fresh
    // socket still holds segmentation back for its handshake (F20 stage 4).
    let mut endpoint = enrolled_quic_endpoint_over(
        aegis_client::prepared_enrolled_quic::enrolled_quic_endpoint_config_for_selection(
            settings.browser_profile_id.as_deref(),
        )?,
        udp,
        runtime,
        std::sync::Arc::clone(&watch.udp_rx),
    )?;
    let endpoint_guard = super::masque::CloseEndpointOnDrop(endpoint.clone());
    endpoint.set_default_client_config(config);
    let chrome = settings.tls_backend == aegis_core::RelayTlsBackend::ChromeLikeExperimental
        && cfg!(feature = "chrome-like-quic");
    let conn = endpoint
        .connect(peer, &authority.authority_host)?
        .await
        .map_err(|error| enrolled_quic_connect_failure(error, chrome))?;
    *watch
        .conn
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(conn.clone());
    established.store(true, Ordering::Relaxed);
    let quic = h3_quinn::Connection::new(conn.clone());
    let mut builder = h3::client::builder();
    builder.enable_extended_connect(true);
    let (h3_owner, mut requests) = builder
        .build::<_, _, Bytes>(quic)
        .await
        .map_err(|error| enrolled_quic_unavailable(&conn, error.into()))?;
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
        .map_err(|error| enrolled_quic_unavailable(&conn, error.into()))?;
    let response = stream
        .recv_response()
        .await
        .map_err(|error| enrolled_quic_unavailable(&conn, error.into()))?;
    if response.status() != http::StatusCode::OK {
        // Unlike a fronted carrier's HTTP error, this response is from the
        // authenticated enrolled server after outer device mTLS. Its refusal
        // is terminal even when the response beats CONNECTION_CLOSE to us.
        anyhow::bail!("enrolled QUIC server refused this device");
    }
    let (app, wire) = tokio::io::duplex(64 * 1024);
    let state = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(CONNECTION_RUNNING));
    let observed = state.clone();
    let progress = conn.clone();
    let custody = endpoint.clone();
    let driver = Driver(super::association_workers::spawn_in_scope(async move {
        let _endpoint = endpoint;
        let _close_on_drop = endpoint_guard;
        let connection = conn;
        let _h3_owner = h3_owner;
        let (mut send, mut recv) = stream.split();
        let (mut local_read, mut local_write) = tokio::io::split(wire);
        let uplink = async {
            let mut bytes = [0u8; 16 * 1024];
            loop {
                let n = local_read.read(&mut bytes).await?;
                if n == 0 {
                    send.finish().await?;
                    break;
                }
                send.send_data(Bytes::copy_from_slice(&bytes[..n])).await?;
            }
            anyhow::Ok(())
        };
        let downlink = async {
            while let Some(mut frame) = recv.recv_data().await? {
                let body = frame.copy_to_bytes(frame.remaining());
                local_write.write_all(&body).await?;
            }
            local_write.shutdown().await?;
            anyhow::Ok(())
        };
        // Only the QUIC connection itself failing is a carrier failure, as
        // for the H2 connection driver. A local half that went away (the
        // session already ended) or a reset of this one stream leaves the
        // connection open and is not remembered against the carrier.
        if tokio::try_join!(uplink, downlink).is_err() && connection.close_reason().is_some() {
            observed.store(CONNECTION_FAILED, Ordering::Release);
        }
    }));
    Ok((
        Box::new(app),
        CarrierDriver::with_connection_state(driver, state)
            .with_quic(progress)
            .with_quic_endpoint(custody),
    ))
}

async fn outer_traffic(
    settings: &RelaySettings,
    connector: OuterConnector,
    tcp_established: &AtomicBool,
    channel: Option<CarrierChannel>,
) -> anyhow::Result<(TrafficCarrier, CarrierDriver)> {
    if channel == Some(CarrierChannel::HttpsWs) {
        outer_secure_ws(settings, connector, tcp_established)
            .await
            .map(|(carrier, driver)| (carrier, CarrierDriver::without_h2_ping(driver)))
    } else if channel == Some(CarrierChannel::MasqueQuic) {
        outer_enrolled_quic(settings, tcp_established, None).await
    } else if channel == Some(CarrierChannel::WebResponse) {
        outer_web_response(settings, connector, tcp_established).await
    } else {
        let (stream, driver) =
            outer_grpc(settings, connector, tcp_established, Purpose::Traffic).await?;
        Ok((Box::new(stream), driver))
    }
}

#[cfg(test)]
async fn open(
    settings: &RelaySettings,
    target_host: String,
    target_port: u16,
    transport: secure_channel::Transport,
) -> anyhow::Result<(aegis_core::carrier_runtime::OwnedCarrier, CarrierDriver)> {
    open_with_endpoint(settings, target_host, target_port, transport, None, None).await
}

#[cfg(test)]
tokio::task_local! {
    // Consume preparation time deterministically without touching solver law,
    // production clocks, entropy or other tests running in this process.
    static LIU_COLD_PREPARATION_DELAY: std::time::Duration;
}

#[cfg(test)]
async fn liu_cold_preparation_delay() {
    if let Ok(delay) = LIU_COLD_PREPARATION_DELAY.try_with(|d| *d) {
        tokio::time::sleep(delay).await;
    }
}

mod establishment;
mod pool_establishment;
mod pool_liveness;
use establishment::open_with_endpoint;

type EnrollmentStream = secure_channel::enrollment_tls::Session<SecureStream>;

/// Confirm a live, currently authorized device certificate without opening a
/// traffic target. This is distinct from an authority issuance receipt.
pub(crate) async fn policy_ack(
    settings: &RelaySettings,
    expected: &aegis_client::online_expectation::OnlineExpectation,
) -> anyhow::Result<tokio::time::Instant> {
    // The per-attempt copy intentionally drops the route program. Admit the
    // complete signed pool before selecting any endpoint or bridge key.
    settings
        .validate_inner_tls_transport()
        .map_err(anyhow::Error::msg)?;
    let mut last = None;
    let pool = super::effective_relay_endpoints(settings);
    // The same failover order as traffic: a carrier known to be blocked on
    // this network is tried last, and pre-authentication blocks are learned.
    let carriers = super::carrier_failover::Session::prepare(settings, &pool)?;
    let order: Vec<usize> = match &carriers {
        Some(session) => session.order().to_vec(),
        None => (0..pool.len()).collect(),
    };
    for index in order {
        let ticket = carriers.as_ref().map(|session| session.ticket(index));
        let selected = super::relay_settings_for_endpoint(settings, &pool[index]);
        match policy_ack_endpoint(&selected, expected, pool[index].channel).await {
            Ok(deadline) => {
                if let Some(ticket) = &ticket {
                    ticket.opened();
                }
                return Ok(deadline);
            }
            Err(error) if retryable_pre_auth_failure(&error) => {
                if let Some(ticket) = &ticket {
                    ticket.failed_before_open(&error);
                }
                last = Some(error)
            }
            Err(error) => return Err(error),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("device policy relay pool is empty")))
}

async fn policy_ack_endpoint(
    settings: &RelaySettings,
    expected: &aegis_client::online_expectation::OnlineExpectation,
    channel: Option<CarrierChannel>,
) -> anyhow::Result<tokio::time::Instant> {
    let liu_origin = settings
        .authenticated_shaping
        .as_ref()
        .and_then(|s| s.liu_channel.as_ref())
        .map(|_| tokio::time::Instant::now());
    settings
        .validate_inner_tls_transport()
        .map_err(anyhow::Error::msg)?;
    let liu_deadline = liu_origin.map(|o| o + std::time::Duration::from_secs(5));
    let liu_admission = if let Some(origin) = liu_origin {
        #[cfg(test)]
        liu_cold_preparation_delay().await;
        let profile = settings
            .authenticated_shaping
            .as_ref()
            .context("Liu profile missing")?;
        let context = profile
            .liu_channel
            .as_ref()
            .context("Liu settings missing")?
            .policy_context()?;
        Some(
            secure_channel::relay_shaping::prepare_liu_admission(
                profile,
                context,
                origin,
                liu_deadline.context("Liu clock missing")?,
            )
            .await?,
        )
    } else {
        None
    };
    let identity = secure_channel::Client::load(
        settings
            .inner_tls
            .as_ref()
            .context("device inner TLS required")?,
    )?;
    let connector = explicit_outer_tls(settings)?;
    let inner_started = AtomicBool::new(false);
    let deadline = liu_deadline
        .unwrap_or_else(|| tokio::time::Instant::now() + std::time::Duration::from_secs(5));
    let result = tokio::time::timeout_at(deadline, async {
        let mut same_carrier_retry = true;
        let (inner, _driver) = loop {
            let tcp_established = AtomicBool::new(false);
            let (carrier, driver) =
                outer_traffic(settings, connector.clone(), &tcp_established, channel).await?;
            inner_started.store(true, Ordering::Relaxed);
            match identity.connect(carrier).await {
                Ok(inner) => break (inner, driver),
                Err(error) => {
                    let retry = same_carrier_retry && driver.reused_refused_before_headers();
                    if driver.reused_refused_before_headers() {
                        driver.fail_pooled();
                    }
                    drop(driver);
                    if retry {
                        same_carrier_retry = false;
                        inner_started.store(false, Ordering::Relaxed);
                        continue;
                    }
                    return Err(carried_outer_response_error(error));
                }
            }
        };
        let mut inner = if matches!(
            channel,
            Some(CarrierChannel::WebResponse | CarrierChannel::MasqueQuic)
        ) {
            aegis_core::carrier_runtime::shape_authenticated(
                inner,
                settings.authenticated_shaping.as_ref(),
            )?
        } else {
            secure_channel::relay_shaping::client_admitted(
                inner,
                settings.authenticated_shaping.as_ref(),
                deadline,
                liu_admission,
            )
            .await?
        };
        aegis_client::policy_ack_exchange::exchange_on_authenticated_stream(
            &mut inner,
            expected.binding(),
            liu_origin.is_some(),
        )
        .await
    })
    .await;
    match result {
        Ok(_) if liu_origin.is_some() && tokio::time::Instant::now() >= deadline => Err(
            anyhow::anyhow!("Liu PolicyAck completed after original deadline"),
        ),
        Ok(result) => result,
        Err(error) if !inner_started.load(Ordering::Relaxed) => {
            Err(CarrierUnavailable::new(anyhow::Error::new(error)).into())
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(any(target_os = "linux", all(test, unix)))]
/// A gateway's single long-lived authenticated PolicyAck stream: one outer
/// connection and one inner device TLS session for every refresh. Dropping
/// it closes both; nothing reconnects behind the caller's back.
pub(crate) struct PolicyRefreshSession {
    stream:
        aegis_client::policy_ack_exchange::RefreshStream<aegis_core::carrier_runtime::OwnedCarrier>,
    _driver: CarrierDriver,
}

#[cfg(any(target_os = "linux", all(test, unix)))]
impl PolicyRefreshSession {
    /// One fresh-nonce ACK on the same stream; the caller bounds the wait.
    pub(crate) async fn refresh(
        &mut self,
        expected: &aegis_client::online_expectation::OnlineExpectation,
    ) -> anyhow::Result<tokio::time::Instant> {
        self.stream.refresh(expected.binding()).await
    }
}

#[cfg(any(target_os = "linux", all(test, unix)))]
/// Open the gateway's refresh stream and return its first ACK. Shaped
/// sessions (and the Liu half-close channel) end after one request, so they
/// are refused here rather than degraded to per-connection ACKs.
pub(crate) async fn open_policy_refresh(
    settings: &RelaySettings,
    expected: &aegis_client::online_expectation::OnlineExpectation,
) -> anyhow::Result<(PolicyRefreshSession, tokio::time::Instant)> {
    settings
        .validate_inner_tls_transport()
        .map_err(anyhow::Error::msg)?;
    anyhow::ensure!(
        settings.authenticated_shaping.is_none(),
        "PolicyAck refresh stream requires an unshaped authenticated session"
    );
    let mut last = None;
    let pool = super::effective_relay_endpoints(settings);
    let carriers = super::carrier_failover::Session::prepare(settings, &pool)?;
    let order: Vec<usize> = match &carriers {
        Some(session) => session.order().to_vec(),
        None => (0..pool.len()).collect(),
    };
    for index in order {
        let ticket = carriers.as_ref().map(|session| session.ticket(index));
        let selected = super::relay_settings_for_endpoint(settings, &pool[index]);
        match policy_refresh_endpoint(&selected, expected, pool[index].channel).await {
            Ok(opened) => {
                if let Some(ticket) = &ticket {
                    ticket.opened();
                }
                return Ok(opened);
            }
            Err(error) if retryable_pre_auth_failure(&error) => {
                if let Some(ticket) = &ticket {
                    ticket.failed_before_open(&error);
                }
                last = Some(error)
            }
            Err(error) => return Err(error),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("device policy relay pool is empty")))
}

#[cfg(any(target_os = "linux", all(test, unix)))]
async fn policy_refresh_endpoint(
    settings: &RelaySettings,
    expected: &aegis_client::online_expectation::OnlineExpectation,
    channel: Option<CarrierChannel>,
) -> anyhow::Result<(PolicyRefreshSession, tokio::time::Instant)> {
    let identity = secure_channel::Client::load(
        settings
            .inner_tls
            .as_ref()
            .context("device inner TLS required")?,
    )?;
    let connector = explicit_outer_tls(settings)?;
    let inner_started = AtomicBool::new(false);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let result = tokio::time::timeout_at(deadline, async {
        // Same pooled-outer handling as the one-shot ACK: a reused outer H2
        // connection refused before headers is failed out of the pool and
        // the open is retried once on a fresh carrier.
        let mut same_carrier_retry = true;
        let (inner, driver) = loop {
            let tcp_established = AtomicBool::new(false);
            let (carrier, driver) =
                outer_traffic(settings, connector.clone(), &tcp_established, channel).await?;
            inner_started.store(true, Ordering::Relaxed);
            match identity.connect(carrier).await {
                Ok(inner) => break (inner, driver),
                Err(error) => {
                    let retry = same_carrier_retry && driver.reused_refused_before_headers();
                    if driver.reused_refused_before_headers() {
                        driver.fail_pooled();
                    }
                    drop(driver);
                    if retry {
                        same_carrier_retry = false;
                        inner_started.store(false, Ordering::Relaxed);
                        continue;
                    }
                    return Err(carried_outer_response_error(error));
                }
            }
        };
        let inner =
            secure_channel::relay_shaping::client_admitted(inner, None, deadline, None).await?;
        let (stream, first) =
            aegis_client::policy_ack_exchange::RefreshStream::open(inner, expected.binding())
                .await?;
        anyhow::Ok((
            PolicyRefreshSession {
                stream,
                _driver: driver,
            },
            first,
        ))
    })
    .await;
    match result {
        Ok(result) => result,
        Err(error) if !inner_started.load(Ordering::Relaxed) => {
            Err(CarrierUnavailable::new(anyhow::Error::new(error)).into())
        }
        Err(error) => Err(error.into()),
    }
}

/// The H2 driver remains owned for the entire enrollment session; cancellation
/// drops both the bounded inner TLS stream and its outer connection task.
pub(crate) struct EnrollmentConnection {
    stream: EnrollmentStream,
    _driver: CarrierDriver,
}

impl EnrollmentConnection {
    pub(crate) fn stream_mut(&mut self) -> &mut EnrollmentStream {
        &mut self.stream
    }
    pub(crate) fn deadline(&self) -> tokio::time::Instant {
        self.stream.deadline()
    }
}

pub(crate) async fn open_enrollment(
    profile: &crate::device_bundle::online::OnlineProfile,
) -> anyhow::Result<EnrollmentConnection> {
    let settings = profile.carrier();
    let identity = secure_channel::enrollment_tls::Client::load(profile.tls())?;
    let connector = explicit_outer_tls(settings)?;
    let tcp_established = AtomicBool::new(false);
    tokio::time::timeout(
        std::time::Duration::from_millis(settings.connect_timeout_ms),
        async {
            let (carrier, driver) =
                outer_grpc(settings, connector, &tcp_established, Purpose::Enrollment).await?;
            // Only a verified, enrollment-only inner stream can reach a caller
            // that has access to invitation/CSR material.
            let stream = identity
                .connect(carrier)
                .await
                .context("enrollment TLS authentication")?;
            anyhow::Ok(EnrollmentConnection {
                stream,
                _driver: driver,
            })
        },
    )
    .await
    .context("enrollment connection deadline exceeded")?
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_with_endpoint(
    local: &mut TcpStream,
    settings: &RelaySettings,
    target_host: String,
    target_port: u16,
    initial_payload: Option<&[u8]>,
    counters: &super::RelaySessionCounters,
    endpoint: Option<&super::endpoint_bandit::Attempt>,
    channel: Option<CarrierChannel>,
    carrier: Option<&super::carrier_failover::Ticket>,
) -> anyhow::Result<()> {
    let (inner, mut driver) = open_with_endpoint(
        settings,
        target_host,
        target_port,
        secure_channel::Transport::Tcp,
        endpoint,
        channel,
    )
    .await?;
    counters.mark_opened();
    crate::ingress::broker::admit_held_socks_connect(local).await?;
    if let Some(ticket) = carrier {
        ticket.opened();
    }
    let watch = pool_liveness::watch(&mut driver, carrier);
    let mut inner = super::byte_progress::ByteProgress::with_endpoint(inner, counters, endpoint);
    #[cfg(test)]
    phase_marks::stamp("ready");
    let session = async {
        if let Some(payload) = initial_payload.filter(|p| !p.is_empty()) {
            inner.write_all(payload).await?;
            inner.flush().await?;
        }
        tokio::io::copy_bidirectional_with_sizes(
            local,
            &mut inner,
            secure_channel::CARRIER_COPY_CHUNK,
            secure_channel::CARRIER_COPY_CHUNK,
        )
        .await?;
        anyhow::Ok(())
    };
    let result = match watch {
        Some(watch) => tokio::select! {
            result = session => result,
            signal = watch => Err(CarrierFrozen(signal).into()),
        },
        None => session.await,
    };
    // Release the stream first so a healthy outer connection can finish.
    drop(inner);
    if let Some(ticket) = carrier {
        if let Err(error) = &result {
            if let Some(CarrierFrozen(signal)) = error.downcast_ref::<CarrierFrozen>() {
                ticket.degraded(*signal);
            }
        }
        let carrier_failed = driver.connection_failed(result.is_err()).await;
        ticket.closed(carrier_failed, counters.received() > 0);
    }
    result
}

pub(super) async fn udp_once_with_endpoint(
    settings: &RelaySettings,
    target: &crate::socks5::ConnectTarget,
    payload: &[u8],
    endpoint: Option<&super::endpoint_bandit::Attempt>,
    carrier: Option<&super::carrier_failover::Ticket>,
    channel: Option<aegis_core::carrier_program::CarrierChannel>,
) -> anyhow::Result<Vec<u8>> {
    use secure_channel::datagram;
    let (mut inner, mut driver) = open_with_endpoint(
        settings,
        target.host.clone(),
        target.port,
        secure_channel::Transport::Udp,
        endpoint,
        channel,
    )
    .await?;
    if let Some(ticket) = carrier {
        ticket.opened();
    }
    // Once write starts, any failure is ambiguous delivery. Never replay this
    // application datagram through another endpoint or a legacy transport.
    let operation = async {
        datagram::write(&mut inner, payload).await?;
        if !payload.is_empty() {
            if let Some(endpoint) = endpoint {
                endpoint.accepted_sent();
            }
        }
        let reply = datagram::read(&mut inner)
            .await?
            .context("secure UDP closed before response")?;
        if !reply.is_empty() {
            if let Some(endpoint) = endpoint {
                endpoint.observed_response();
            }
        }
        anyhow::Ok(reply)
    };
    let result = match tokio::time::timeout(
        std::time::Duration::from_millis(settings.connect_timeout_ms),
        operation,
    )
    .await
    {
        Ok(result) => result.map_err(super::udp_payload_committed),
        Err(error) => Err(super::udp_payload_committed(error.into())),
    };
    drop(inner);
    if let Some(ticket) = carrier {
        let response = result.as_ref().is_ok_and(|reply| !reply.is_empty());
        let carrier_failed = driver.connection_failed(result.is_err()).await;
        ticket.closed(carrier_failed, response);
    }
    result
}

pub(super) async fn udp_flow_with_endpoint(
    settings: &RelaySettings,
    target: &crate::socks5::ConnectTarget,
    outbound_rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
    incoming_tx: &tokio::sync::mpsc::Sender<crate::socks5::UdpPacket>,
    endpoint: Option<&super::endpoint_bandit::Attempt>,
    carrier: Option<&super::carrier_failover::Ticket>,
    channel: Option<aegis_core::carrier_program::CarrierChannel>,
) -> anyhow::Result<()> {
    use secure_channel::datagram;
    let (inner, mut driver) = open_with_endpoint(
        settings,
        target.host.clone(),
        target.port,
        secure_channel::Transport::Udp,
        endpoint,
        channel,
    )
    .await?;
    if let Some(ticket) = carrier {
        ticket.opened();
    }
    let watch = pool_liveness::watch(&mut driver, carrier);
    let (mut reader, mut writer) = tokio::io::split(inner);
    let committed = AtomicBool::new(false);
    let responded = AtomicBool::new(false);

    let sending = async {
        while let Some(payload) = outbound_rx.recv().await {
            // Mark before the first await so partial writes are never replayed.
            committed.store(true, Ordering::Relaxed);
            datagram::write(&mut writer, &payload).await?;
            if !payload.is_empty() {
                if let Some(endpoint) = endpoint {
                    endpoint.accepted_sent();
                }
            }
        }
        writer.shutdown().await?;
        anyhow::Ok(())
    };
    let receiving = async {
        while let Some(payload) = datagram::read(&mut reader).await? {
            let positive = !payload.is_empty();
            responded.store(true, Ordering::Relaxed);
            incoming_tx
                .send(crate::socks5::UdpPacket {
                    target: target.clone(),
                    payload,
                })
                .await
                .map_err(|_| anyhow::anyhow!("secure UDP response receiver closed"))?;
            if positive {
                if let Some(endpoint) = endpoint {
                    endpoint.observed_response();
                }
            }
        }
        anyhow::Ok(())
    };
    // Each direction owns its frame future until completion. Dropping either
    // cancels the entire flow; no select branch restarts a partial frame read.
    // A frozen carrier ends the flow; its datagrams are never replayed.
    let frozen = async {
        match watch {
            Some(watch) => Err(anyhow::Error::from(CarrierFrozen(watch.await))),
            None => std::future::pending().await,
        }
    };
    let result = tokio::select! {
        result = sending => result,
        result = receiving => result,
        result = frozen => result,
    };
    drop((reader, writer));
    if let Some(ticket) = carrier {
        if let Err(error) = &result {
            if let Some(CarrierFrozen(signal)) = error.downcast_ref::<CarrierFrozen>() {
                ticket.degraded(*signal);
            }
        }
        let carrier_failed = driver.connection_failed(result.is_err()).await;
        ticket.closed(carrier_failed, responded.load(Ordering::Relaxed));
    }
    result.map_err(|error| {
        if committed.load(Ordering::Relaxed) {
            super::udp_payload_committed(error)
        } else {
            error
        }
    })
}

#[cfg(test)]
pub(super) mod tests;

#[cfg(test)]
#[path = "secure/enrollment_tests.rs"]
mod enrollment_tests;

// Real server-side ECH requires the AWS-LC SSL bindings of this feature.
#[cfg(all(test, feature = "chrome-like-tls", unix))]
#[path = "secure/ech_edge_tests.rs"]
mod ech_edge_tests;

#[cfg(all(test, feature = "chrome-like-tls", any(unix, windows)))]
#[path = "secure/chrome_family_tests.rs"]
pub(super) mod chrome_family_tests;

#[cfg(all(test, target_os = "linux", feature = "chrome-like-tls"))]
#[path = "secure/wire_evidence_tests.rs"]
mod wire_evidence_tests;

#[cfg(test)]
#[path = "secure/outer_key_tests.rs"]
pub(super) mod outer_key_tests;

// The enrolled Chrome-class QUIC client exists only with this feature.
#[cfg(all(test, feature = "chrome-like-quic"))]
#[path = "secure/hybrid_kx_quic_tests.rs"]
mod hybrid_kx_quic_tests;
