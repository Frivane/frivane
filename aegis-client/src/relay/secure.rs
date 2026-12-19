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
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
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
/// The HTTP/2 driver ended without an error.
const CONNECTION_ENDED: u8 = 1;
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

/// When the last stream ended. A PING does not move this: the RTT probe
/// shares the traffic connection and must not keep a dead mapping alive.
struct Quiet {
    since: Option<tokio::time::Instant>,
}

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
    /// Streams this side has opened and not yet dropped. Compared with the
    /// server's SETTINGS_MAX_CONCURRENT_STREAMS so a new stream never waits
    /// in h2's `ready` queue.
    active: std::sync::Arc<AtomicUsize>,
    /// h2 refused another POST because this connection is already at its
    /// stream cap. Cleared when a stream ends and a slot may exist again.
    saturated: std::sync::Arc<AtomicBool>,
    quiet: std::sync::Arc<std::sync::Mutex<Quiet>>,
    /// Time from a stream's request to its response headers. The RTT probe
    /// reads this instead of sending a PING when the connection is busy or
    /// liveness holds the PING handle.
    traffic_rtt: std::sync::Mutex<Option<std::time::Duration>>,
    /// Set before that drop. The HTTP/2 task may still be polled; writes then
    /// stop at the TLS boundary, so the close sends no GOAWAY and no
    /// close_notify.
    silent: std::sync::Arc<AtomicBool>,
    /// One failover liveness loop for this connection. Each session
    /// subscribes; the loop sends a single PING per interval.
    liveness: std::sync::Mutex<Option<std::sync::Arc<ConnectionLiveness>>>,
    /// Send progress of every stream; a stream that cannot send for
    /// [`send_stall::SEND_STALL`] while none sends ends this connection.
    send: std::sync::Arc<send_stall::ConnectionSend>,
}

/// Process-local number of a carrier connection, for the private log.
static CARRIER_CONNECTIONS: AtomicU64 = AtomicU64::new(0);

/// Decrements [`SharedOuter::active`] when the stream is dropped.
struct StreamPermit {
    active: std::sync::Arc<AtomicUsize>,
    saturated: std::sync::Arc<AtomicBool>,
    quiet: std::sync::Arc<std::sync::Mutex<Quiet>>,
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            let mut quiet = self.quiet.lock().unwrap_or_else(|error| error.into_inner());
            // The stream that opened first can close last. Matching it to
            // the newest reservation left `since` unset, so the connection
            // was reused after any pause. A reservation that already won
            // the race has incremented `active`; idle checks refuse that.
            if self.active.load(Ordering::Acquire) == 0 {
                quiet.since = Some(tokio::time::Instant::now());
            }
        }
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

fn note_traffic_rtt(shared: &SharedOuter, started: tokio::time::Instant) {
    let elapsed = started.elapsed();
    *shared
        .traffic_rtt
        .lock()
        .unwrap_or_else(|poison| poison.into_inner()) = Some(elapsed);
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
    _sampler: Option<aegis_client::connection::Sampler>,
    quic: Option<quinn::Connection>,
    datagrams: Option<secure_channel::quic_datagram::Binding>,
    /// One counted stream on a pooled connection. Other carriers have none.
    permit: Option<StreamPermit>,
    /// Set for a pooled HTTP/2 stream. Empty for QUIC, WebSocket and enrollment.
    admission: Option<std::sync::Arc<StreamAdmission>>,
    /// The dedicated enrolled QUIC endpoint, owned with this session.
    quic_endpoint: Option<quinn::Endpoint>,
    quic_reply: Option<tokio::sync::oneshot::Receiver<anyhow::Result<()>>>,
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
            _sampler: None,
            quic: None,
            datagrams: None,
            permit: None,
            admission: None,
            quic_endpoint: None,
            quic_reply: None,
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
            _sampler: None,
            quic: None,
            datagrams: None,
            permit: None,
            admission: None,
            quic_endpoint: None,
            quic_reply: None,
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
            _sampler: None,
            quic: None,
            datagrams: None,
            permit: Some(permit),
            admission: Some(admission),
            quic_endpoint: None,
            quic_reply: None,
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
        self._sampler = Some(aegis_client::connection::sample_quic(&connection));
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

mod handshake_failure;
use handshake_failure::outer_handshake_failure;

/// Retry only before device authentication. Certificate, ECH and identity
/// failures are not retries. See `aegis_client::carrier_session`.
pub(super) fn retryable_pre_auth_failure(error: &anyhow::Error) -> bool {
    !super::fleet::authentication_seen()
        && matches!(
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum LivenessNote {
    Quiet,
    Collapse(u64),
    Freeze,
}

struct ConnectionLiveness {
    subscribers: AtomicUsize,
    notes: tokio::sync::watch::Sender<LivenessNote>,
    watch: tokio::sync::watch::Receiver<LivenessNote>,
    /// Highest collapse generation already given to the failover controller.
    reported_collapse: AtomicU64,
    /// Freeze is recorded once; later sessions still close, without a second count.
    reported_freeze: AtomicBool,
}

struct LivenessSub {
    hub: std::sync::Arc<ConnectionLiveness>,
}

impl Drop for LivenessSub {
    fn drop(&mut self) {
        self.hub.subscribers.fetch_sub(1, Ordering::AcqRel);
    }
}

fn subscribe_connection_liveness(
    shared: &std::sync::Arc<SharedOuter>,
    policy: super::carrier_failover::Liveness,
) -> (tokio::sync::watch::Receiver<LivenessNote>, LivenessSub) {
    let mut slot = shared
        .liveness
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if let Some(hub) = slot.as_ref() {
        hub.subscribers.fetch_add(1, Ordering::AcqRel);
        return (
            hub.watch.clone(),
            LivenessSub {
                hub: std::sync::Arc::clone(hub),
            },
        );
    }
    let (notes, watch) = tokio::sync::watch::channel(LivenessNote::Quiet);
    let hub = std::sync::Arc::new(ConnectionLiveness {
        subscribers: AtomicUsize::new(1),
        notes,
        watch: watch.clone(),
        reported_collapse: AtomicU64::new(0),
        reported_freeze: AtomicBool::new(false),
    });
    *slot = Some(std::sync::Arc::clone(&hub));
    drop(slot);
    let weak = std::sync::Arc::downgrade(shared);
    let task_hub = std::sync::Arc::clone(&hub);
    tokio::spawn(async move {
        run_connection_liveness(weak, task_hub, policy).await;
    });
    (watch, LivenessSub { hub })
}

fn clear_liveness_slot(
    weak: &std::sync::Weak<SharedOuter>,
    hub: &std::sync::Arc<ConnectionLiveness>,
) {
    let Some(shared) = weak.upgrade() else {
        return;
    };
    let mut slot = shared
        .liveness
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if slot
        .as_ref()
        .is_some_and(|current| std::sync::Arc::ptr_eq(current, hub))
    {
        *slot = None;
    }
}

async fn run_connection_liveness(
    weak: std::sync::Weak<SharedOuter>,
    hub: std::sync::Arc<ConnectionLiveness>,
    policy: super::carrier_failover::Liveness,
) {
    let mut collapse_gen = 0u64;
    loop {
        tokio::time::sleep(policy.interval).await;
        if hub.subscribers.load(Ordering::Acquire) == 0 {
            let Some(shared) = weak.upgrade() else {
                return;
            };
            let mut slot = shared
                .liveness
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if hub.subscribers.load(Ordering::Acquire) == 0 {
                if slot
                    .as_ref()
                    .is_some_and(|current| std::sync::Arc::ptr_eq(current, &hub))
                {
                    *slot = None;
                }
                return;
            }
        }
        let Some(shared) = weak.upgrade() else {
            return;
        };
        // No open stream: a PING here would be traffic on an idle carrier.
        if shared.active.load(Ordering::Acquire) == 0 {
            continue;
        }
        let Some(ping) = take_shared_ping(&shared) else {
            continue;
        };
        let mut loan = PingLoan {
            shared: std::sync::Arc::clone(&shared),
            ping: Some(ping),
        };
        let started = tokio::time::Instant::now();
        let outcome = tokio::time::timeout(
            policy.timeout,
            loan.ping.as_mut().expect("loan").ping(h2::Ping::opaque()),
        )
        .await;
        drop(loan);
        drop(shared);
        match outcome {
            Ok(Ok(_)) => {
                if started.elapsed() >= policy.collapse {
                    collapse_gen = collapse_gen.saturating_add(1);
                    let _ = hub.notes.send(LivenessNote::Collapse(collapse_gen));
                }
            }
            Ok(Err(_)) => {
                clear_liveness_slot(&weak, &hub);
                return;
            }
            // Timeout: subscribers learn Freeze before the driver is aborted.
            Err(_) => {
                if let Some(shared) = weak.upgrade() {
                    pool_liveness::publish_freeze(
                        &hub.notes,
                        &shared.state,
                        &shared.driver.0.abort_handle(),
                    );
                } else {
                    pool_liveness::note_freeze(&hub.notes);
                }
                clear_liveness_slot(&weak, &hub);
                return;
            }
        }
    }
}

async fn follow_connection_liveness(
    mut watch: tokio::sync::watch::Receiver<LivenessNote>,
    guard: LivenessSub,
    ticket: super::carrier_failover::Ticket,
) -> aegis_core::brain::carrier_failover::CarrierSignal {
    use aegis_core::brain::carrier_failover::CarrierSignal;
    // A subscriber starts at the note already published. Replaying it would
    // count one old PONG again for every session that joins later.
    let mut seen = match *watch.borrow_and_update() {
        LivenessNote::Collapse(gen) => gen,
        LivenessNote::Freeze => {
            note_shared_freeze(&guard, &ticket);
            return CarrierSignal::SessionFreeze;
        }
        LivenessNote::Quiet => 0,
    };
    loop {
        if watch.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        match *watch.borrow_and_update() {
            LivenessNote::Collapse(gen) if gen != seen => {
                seen = gen;
                let record = guard.hub.reported_collapse.fetch_max(gen, Ordering::AcqRel) < gen;
                ticket.note_shared_liveness(CarrierSignal::ThroughputCollapse, record);
            }
            LivenessNote::Freeze => {
                note_shared_freeze(&guard, &ticket);
                return CarrierSignal::SessionFreeze;
            }
            _ => {}
        }
    }
}

/// One freeze record for the connection. Every session is marked degraded
/// so a clean close cannot clear that record, and every session still ends.
fn note_shared_freeze(guard: &LivenessSub, ticket: &super::carrier_failover::Ticket) {
    use aegis_core::brain::carrier_failover::CarrierSignal;
    let record = !guard.hub.reported_freeze.swap(true, Ordering::AcqRel);
    ticket.note_shared_liveness(CarrierSignal::SessionFreeze, record);
}

fn session_liveness(
    driver: &mut CarrierDriver,
    ticket: &super::carrier_failover::Ticket,
) -> Option<
    std::pin::Pin<
        Box<
            dyn std::future::Future<Output = aegis_core::brain::carrier_failover::CarrierSignal>
                + Send,
        >,
    >,
> {
    let policy = ticket.liveness()?;
    let ticket = ticket.clone();
    if let Some(shared) = driver.kept.clone() {
        let (watch, guard) = subscribe_connection_liveness(&shared, policy);
        Some(Box::pin(follow_connection_liveness(watch, guard, ticket)))
    } else {
        Some(Box::pin(watch_liveness(
            driver.take_ping()?,
            policy,
            ticket,
        )))
    }
}

/// One RTT sample from a pooled traffic connection that is carrying a stream.
/// Shaping owns the wire schedule, so the probe is off. An idle connection
/// is not pinged. A live stream contributes the time to its response headers,
/// or one PING when that sample does not exist yet and liveness is not using
/// the handle. The PING handle is always put back, including on error.
#[cfg(any(target_os = "android", test))]
pub(crate) async fn watch_outer_ping(
    settings: &RelaySettings,
    stop: &AtomicBool,
    mut on_sample: impl FnMut(std::time::Duration),
    mut on_fail: impl FnMut(&'static str),
) {
    if settings.authenticated_shaping.is_some() {
        until_stop(stop).await;
        return;
    }
    let ping_ok = settings
        .carrier_failover
        .as_ref()
        .is_none_or(|policy| !policy.liveness_enabled());
    while !stop.load(Ordering::Acquire) {
        let Some(shared) = pooled_for_ping(settings).await else {
            if !wait_for_stop(stop, std::time::Duration::from_secs(1)).await {
                break;
            }
            continue;
        };
        if shared.active.load(Ordering::Acquire) == 0 {
            drop(shared);
            if !wait_for_stop(stop, std::time::Duration::from_millis(200)).await {
                break;
            }
            continue;
        }
        let sample = shared
            .traffic_rtt
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .as_ref()
            .copied();
        let outcome = if let Some(elapsed) = sample {
            drop(shared);
            Ok(elapsed)
        } else if ping_ok {
            let pending = ping_once(std::sync::Arc::clone(&shared));
            drop(shared);
            tokio::pin!(pending);
            tokio::select! {
                result = pending.as_mut() => result,
                () = until_stop(stop) => break,
            }
        } else {
            drop(shared);
            Err(anyhow::anyhow!("liveness holds the outer ping"))
        };
        match outcome {
            Ok(elapsed) => {
                on_sample(elapsed);
                while !stop.load(Ordering::Acquire) {
                    if !wait_for_stop(stop, std::time::Duration::from_millis(200)).await {
                        return;
                    }
                    let Some(again) = pooled_for_ping(settings).await else {
                        break;
                    };
                    if again.active.load(Ordering::Acquire) == 0 {
                        break;
                    }
                }
            }
            Err(_) => {
                on_fail("ping");
                if !wait_for_stop(stop, std::time::Duration::from_millis(400)).await {
                    break;
                }
            }
        }
    }
}

#[cfg(any(target_os = "android", test))]
async fn pooled_for_ping(settings: &RelaySettings) -> Option<std::sync::Arc<SharedOuter>> {
    let key = outer_pool_key(settings);
    let pool = outer_pool().lock().await;
    let set = pool.get(&key)?;
    set.live
        .iter()
        .filter(|conn| conn.state.load(Ordering::Acquire) == CONNECTION_RUNNING)
        .max_by_key(|conn| conn.active.load(Ordering::Acquire))
        .cloned()
}

fn take_shared_ping(shared: &SharedOuter) -> Option<h2::PingPong> {
    shared
        .ping
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .take()
}

fn restore_shared_ping(shared: &SharedOuter, ping: h2::PingPong) {
    let mut slot = shared
        .ping
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if slot.is_none() {
        *slot = Some(ping);
    }
}

/// One PING for a stream whose send window stays shut (send_stall). The
/// answer arrives as received bytes; the handle goes back afterwards.
fn ping_for_stalled_send(shared: &std::sync::Weak<SharedOuter>) -> send_stall::Probe {
    let Some(shared) = shared.upgrade() else {
        return send_stall::Probe::Busy;
    };
    let Some(ping) = take_shared_ping(&shared) else {
        return send_stall::Probe::Busy;
    };
    let mut loan = PingLoan {
        shared,
        ping: Some(ping),
    };
    tokio::spawn(async move {
        if let Some(ping) = loan.ping.as_mut() {
            let pong =
                tokio::time::timeout(send_stall::SEND_STALL, ping.ping(h2::Ping::opaque())).await;
            if matches!(pong, Ok(Ok(_))) {
                loan.shared.send.answered();
            }
        }
    });
    send_stall::Probe::Sent
}

/// Puts the PING handle back if the round trip is cancelled.
struct PingLoan {
    shared: std::sync::Arc<SharedOuter>,
    ping: Option<h2::PingPong>,
}

impl Drop for PingLoan {
    fn drop(&mut self) {
        if let Some(ping) = self.ping.take() {
            restore_shared_ping(&self.shared, ping);
        }
    }
}

#[cfg(any(target_os = "android", test))]
async fn ping_once(shared: std::sync::Arc<SharedOuter>) -> anyhow::Result<std::time::Duration> {
    let mut loan = PingLoan {
        shared: std::sync::Arc::clone(&shared),
        ping: Some(take_shared_ping(&shared).context("outer ping handle missing")?),
    };
    let started = tokio::time::Instant::now();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        loan.ping.as_mut().expect("loan").ping(h2::Ping::opaque()),
    )
    .await;
    drop(loan);
    match result {
        Ok(Ok(_)) => Ok(started.elapsed()),
        Ok(Err(_)) => Err(anyhow::anyhow!("outer ping refused")),
        Err(_) => Err(anyhow::anyhow!("outer ping timed out")),
    }
}

#[cfg(any(target_os = "android", test))]
async fn until_stop(stop: &AtomicBool) {
    while !stop.load(Ordering::Acquire) {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[cfg(any(target_os = "android", test))]
async fn wait_for_stop(stop: &AtomicBool, total: std::time::Duration) -> bool {
    let step = std::time::Duration::from_millis(100);
    let mut left = total;
    while !left.is_zero() {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        let slice = if left < step { left } else { step };
        tokio::time::sleep(slice).await;
        left = left.saturating_sub(slice);
    }
    !stop.load(Ordering::Acquire)
}

include!("secure/phase_marks.rs");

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
pub(super) fn explicit_outer_tls(settings: &RelaySettings) -> anyhow::Result<OuterConnector> {
    let roots = explicit_outer_roots(settings)?;
    anyhow::ensure!(
        !roots.is_empty(),
        "explicit outer TLS trust bundle required"
    );
    Ok(aegis_client::prepared_outer_tls::enrolled_outer_connector(settings, roots, false)?.0)
}

#[path = "secure/pool_partition.rs"]
mod pool_partition;
use pool_partition::{outer_pool_key, OuterPoolKey};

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

/// Unsigned profiles, an HTTPS bridge and a fronted route stay at
/// [`IDLE_REUSE`]. An explicit `carrier_idle_ms` of 15 s..120 s replaces it
/// only for a direct relay. 120 s is the longest window that leaves 30 s
/// under the relay's opt-in post-auth hold. The product bundle does not
/// deliver this value.
pub(super) fn reuse_window(settings: &RelaySettings) -> std::time::Duration {
    if !direct_carrier_idle(settings) {
        return IDLE_REUSE;
    }
    let max = aegis_core::config_types::DIRECT_CARRIER_IDLE_MS;
    match settings.carrier_idle_ms {
        Some(ms) if (15_000..=max).contains(&ms) => std::time::Duration::from_millis(ms),
        _ => IDLE_REUSE,
    }
}

fn direct_carrier_idle(settings: &RelaySettings) -> bool {
    if settings.https_bridge.is_some() {
        return false;
    }
    let Some(program) = settings.carrier_program.as_ref() else {
        return true;
    };
    let fronted = program.routes.iter().any(|route| {
        matches!(
            route.channel,
            CarrierChannel::FrontedH2
                | CarrierChannel::GrpcDatagramFronted
                | CarrierChannel::OwnHttpsBridge
                | CarrierChannel::WebResponse
        )
    });
    let direct = program.routes.iter().any(|route| {
        matches!(
            route.channel,
            CarrierChannel::DirectH2 | CarrierChannel::GrpcDatagramDirect
        )
    });
    direct && !fronted
}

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
    /// The path generation the dial began in.
    generation: u64,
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
                {
                    let mut quiet = shared
                        .quiet
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    quiet.since = None;
                }
                return Some(StreamPermit {
                    active: std::sync::Arc::clone(&shared.active),
                    saturated: std::sync::Arc::clone(&shared.saturated),
                    quiet: std::sync::Arc::clone(&shared.quiet),
                });
            }
            Err(current) => active = current,
        }
    }
}

fn connection_is_idle(shared: &SharedOuter, window: std::time::Duration) -> bool {
    if shared.active.load(Ordering::Acquire) != 0 {
        return false;
    }
    let quiet = shared
        .quiet
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    quiet.since.is_some_and(|at| at.elapsed() > window)
}

/// Remove connections that have been silent too long. The caller drops the
/// returned Arcs after releasing the pool lock, which closes them.
fn take_idle(set: &mut OuterSet, window: std::time::Duration) -> Vec<std::sync::Arc<SharedOuter>> {
    let mut retired = Vec::new();
    set.live.retain(|conn| {
        if connection_is_idle(conn, window) {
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
    DialClaim::Mine(DialSlot {
        key,
        inflight,
        generation: network_change::path_generation(),
    })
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

/// One gRPC POST. Reused streams and fresh direct SOCKS streams can send
/// the inner ClientHello with HEADERS. Both still validate the HTTP response
/// before reading any inner TLS bytes. Only reused streams can redial.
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
    /// Set for a pipelined POST, whose headers arrive on the first read.
    rtt: Option<(std::sync::Arc<SharedOuter>, tokio::time::Instant)>,
    /// Bounds a wait for send window (send_stall).
    watch: Option<send_stall::SendWatch>,
}

impl OuterH2 {
    fn settled(
        stream: H2Stream,
        state: std::sync::Arc<std::sync::atomic::AtomicU8>,
        headers_seen: std::sync::Arc<AtomicBool>,
        send: Option<std::sync::Arc<send_stall::ConnectionSend>>,
    ) -> Self {
        Self {
            send: None,
            pending: None,
            ready: Some(stream),
            write_reserved: 0,
            state,
            headers_seen,
            rtt: None,
            watch: send.map(send_stall::SendWatch::new),
        }
    }

    fn early(
        send: h2::SendStream<Bytes>,
        response: h2::client::ResponseFuture,
        state: std::sync::Arc<std::sync::atomic::AtomicU8>,
        headers_seen: std::sync::Arc<AtomicBool>,
        rtt: Option<(std::sync::Arc<SharedOuter>, tokio::time::Instant)>,
    ) -> Self {
        let watch = rtt
            .as_ref()
            .map(|(shared, _)| send_stall::SendWatch::new(std::sync::Arc::clone(&shared.send)));
        Self {
            send: Some(send),
            pending: Some(Box::pin(response)),
            ready: None,
            write_reserved: 0,
            state,
            headers_seen,
            rtt,
            watch,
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
                #[cfg(windows)]
                crate::windows_path_events::mark(
                    "headers",
                    crate::windows_path_events::connection_id(&self.state),
                );
                if let Some((shared, started)) = self.rtt.take() {
                    note_traffic_rtt(&shared, started);
                }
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
        let written = if let Some(ready) = this.ready.as_mut() {
            Pin::new(ready).poll_write(cx, buf)
        } else {
            this.poll_write_early(cx, buf)
        };
        send_stall::observe(this.watch.as_mut(), written, cx)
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
    mode: optimistic::Post,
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
    let started = tokio::time::Instant::now();
    let (response, body) = match send.send_request(request, false) {
        Ok(opened) => {
            #[cfg(windows)]
            crate::windows_path_events::mark(
                "stream",
                crate::windows_path_events::connection_id(&shared.state),
            );
            opened
        }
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
        reused: matches!(mode, optimistic::Post::Reused),
        headers_seen: std::sync::Arc::clone(&headers_seen),
    });
    if !matches!(mode, optimistic::Post::Wait) {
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
                Some((std::sync::Arc::clone(shared), started)),
            )),
            driver,
        )));
    }
    let response = match response.await {
        Ok(response) => {
            admission.headers_seen.store(true, Ordering::Release);
            note_traffic_rtt(shared, started);
            #[cfg(windows)]
            crate::windows_path_events::mark(
                "headers",
                crate::windows_path_events::connection_id(&shared.state),
            );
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
            Some(std::sync::Arc::clone(&shared.send)),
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
            let retired = take_idle(set, reuse_window(settings));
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
                match open_h2_stream(&shared, request.clone(), optimistic::Post::Reused, permit)
                    .await
                {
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

/// Keep a connection dialled in path generation `dialled` for reuse.
async fn remember_outer(
    settings: &RelaySettings,
    shared: std::sync::Arc<SharedOuter>,
    dialled: u64,
) {
    // Callers already decided reuse is on. A warm dial runs in `tokio::spawn`,
    // which does not inherit the test task-local, so this must not consult it.
    let key = outer_pool_key(settings);
    let mut pool = outer_pool().lock().await;
    let now = network_change::path_generation();
    remember_in(&mut pool, key, shared, dialled, now);
}

/// As `remember_outer`, on a given pool table: a connection from a path
/// generation before `now` is retired, never kept.
fn remember_in(
    pool: &mut std::collections::HashMap<OuterPoolKey, OuterSet>,
    key: OuterPoolKey,
    shared: std::sync::Arc<SharedOuter>,
    dialled: u64,
    now: u64,
) {
    if shared.state.load(Ordering::Acquire) != CONNECTION_RUNNING {
        return;
    }
    if network_change::left_behind(&shared, dialled, now) {
        return;
    }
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
    tokio::spawn(pool_partition::inherit(async move {
        let marker = AtomicBool::new(false);
        if let Ok(shared) = establish_shared(&settings, connector, &marker).await {
            remember_outer(&settings, shared, slot.generation).await;
        }
        drop(slot);
    }));
}

/// Counts bytes the peer sends. Idle retirement reads that instant. Once
/// [`RecvMark::silent`] is set, nothing further is written: dropping the
/// HTTP/2 task must not emit a GOAWAY or a TLS close_notify.
struct RecvMark<IO> {
    inner: IO,
    /// Last byte the peer sent, including a PONG. Idle retirement uses Quiet.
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
            match record_rejection(settings, &error) {
                EchRejection::RetryAdmitted => {}
                EchRejection::Refused => {
                    return Err(outer_handshake_failure(error).context(
                        "required ECH was refused; no usable authenticated retry configs",
                    ))
                }
                EchRejection::NotEch => return Err(outer_handshake_failure(error)),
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
        let number = CARRIER_CONNECTIONS.fetch_add(1, Ordering::Relaxed) + 1;
        let send = send_stall::ConnectionSend::new(state.clone(), Some(last_recv.clone()), number);
        super::explain::carrier_connection(number, None);
        // Opt-in path record: which flow's dial made this connection, and
        // when and how its HTTP/2 driver ended.
        #[cfg(windows)]
        let id = crate::windows_path_events::connection_id(&state);
        #[cfg(windows)]
        crate::windows_path_events::mark("connection", id);
        let driver = Driver(tokio::spawn(async move {
            let ended = connection.await;
            #[cfg(windows)]
            crate::windows_path_events::note_global(format_args!(
                "carrier conn={id:06x} ended {}",
                match &ended {
                    Ok(()) => "ok".to_string(),
                    Err(error) => format!("error={:.120}", error.to_string()),
                }
            ));
            super::explain::carrier_connection(number, Some(ended.is_ok()));
            let outcome = if ended.is_ok() {
                CONNECTION_ENDED
            } else {
                CONNECTION_FAILED
            };
            observed.store(outcome, Ordering::Release);
        }));
        send.set_abort(driver.0.abort_handle());
        let shared = std::sync::Arc::new(SharedOuter {
            sender: std::sync::Mutex::new(client),
            state,
            ping: std::sync::Mutex::new(ping),
            driver,
            active: std::sync::Arc::new(AtomicUsize::new(0)),
            saturated: std::sync::Arc::new(AtomicBool::new(false)),
            silent,
            quiet: std::sync::Arc::new(std::sync::Mutex::new(Quiet {
                since: Some(tokio::time::Instant::now()),
            })),
            traffic_rtt: std::sync::Mutex::new(None),
            liveness: std::sync::Mutex::new(None),
            send,
        });
        let weak = std::sync::Arc::downgrade(&shared);
        shared
            .send
            .set_pinger(Box::new(move || ping_for_stalled_send(&weak)));
        Ok(shared)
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
    fresh: optimistic::Post,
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
                    return Err(CarrierUnavailable::new(
                        aegis_client::carrier_session::PoolSaturated.into(),
                    )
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
                    let opened = match open_h2_stream(&shared, request, fresh, permit).await {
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
                    remember_outer(settings, std::sync::Arc::clone(&shared), slot.generation).await;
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
    match open_h2_stream(&shared, request, optimistic::Post::Wait, permit).await {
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
    let tls = connector
        .connect(authority.tls_server_name, tcp)
        .await
        .map_err(outer_handshake_failure)?;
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
    let limits = WebLimits {
        tcp_rotation: aegis_client::tcp_rotation::effective(
            &private.authority,
            &private.tcp_rotation,
        ),
        ..WebLimits::default()
    };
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

mod enrolled_refusal;
use enrolled_refusal::{enrolled_quic_connect_failure, enrolled_quic_unavailable};

#[path = "secure/enrolled.rs"]
mod enrolled;
mod quic_pool;
#[cfg(test)]
use enrolled::dial_enrolled_quic;
use enrolled::outer_enrolled_quic;
#[cfg(test)]
pub(crate) use quic_pool::{test_quic, test_quic_attempts};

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
        let fresh = optimistic::Post::fresh(settings, channel);
        let (stream, driver) = outer_grpc(
            settings,
            connector,
            tcp_established,
            Purpose::Traffic,
            fresh,
        )
        .await?;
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
mod handshake_slot;
mod optimistic;
#[cfg(test)]
pub(crate) fn handshake_estimate_on(server: &str) -> bool {
    handshake_slot::HandshakeSlot::estimating(server)
}
mod network_change;
#[cfg_attr(not(windows), allow(unused_imports))]
pub(crate) use network_change::retire_outer_connections;
mod pool_establishment;
mod pool_liveness;
#[cfg(target_os = "linux")]
mod pool_reset;
#[cfg(target_os = "linux")]
pub(crate) use pool_reset::abandon_outer_pool;
mod quic_v2;
pub(super) mod send_stall;
use establishment::open_with_endpoint;

type EnrollmentStream = secure_channel::enrollment_tls::Session<SecureStream>;

mod control;
#[cfg(any(target_os = "linux", all(test, unix)))]
pub(crate) use super::fleet::open_policy_refresh;
pub(crate) use super::fleet::policy_ack;
pub(crate) use control::{fetch_fleet, fetch_floor, policy_ack as policy_ack_server};
#[cfg(any(target_os = "linux", all(test, unix)))]
pub(crate) use control::{open_policy_refresh as open_policy_refresh_server, PolicyRefreshSession};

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
            let (carrier, driver) = outer_grpc(
                settings,
                connector,
                &tcp_established,
                Purpose::Enrollment,
                optimistic::Post::Wait,
            )
            .await?;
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
    let prefix =
        optimistic::Prefix::begin(local, settings, channel, initial_payload, counters).await?;
    let (inner, mut driver) = quic_v2::open(
        carrier,
        channel,
        establishment::open_session(
            settings,
            target_host,
            target_port,
            secure_channel::Transport::Tcp,
            endpoint,
            channel,
            prefix,
        ),
    )
    .await?;
    counters.mark_opened();
    crate::ingress::broker::admit_held_socks_connect(local).await?;
    if let Some(ticket) = carrier {
        ticket.opened();
    }
    let watch = carrier.and_then(|ticket| session_liveness(&mut driver, ticket));
    let mut inner = super::byte_progress::ByteProgress::with_endpoint(inner, counters, endpoint);
    #[cfg(test)]
    phase_marks::stamp("ready");
    // Opt-in path record: the relay connected the target and the local
    // connection was admitted.
    #[cfg(windows)]
    crate::windows_path_events::mark("ready", 0);
    let session = async {
        if let Some(payload) = initial_payload.filter(|p| !p.is_empty()) {
            inner.write_all(payload).await?;
            inner.flush().await?;
        }
        // Opt-in path record: where the relay side of the flow waits (the
        // bridge's data, room in the carrier, the carrier write itself).
        #[cfg(windows)]
        let (mut local, mut inner) = {
            crate::windows_relay_pace::note_bridge_buffers(local);
            let pace = crate::windows_relay_pace::FlowPace::new();
            (pace.bridge(&mut *local), pace.carrier(&mut inner))
        };
        #[cfg(windows)]
        let (local, inner) = (&mut local, &mut inner);
        #[cfg(not(windows))]
        let inner = &mut inner;
        tokio::io::copy_bidirectional_with_sizes(
            local,
            inner,
            secure_channel::CARRIER_COPY_CHUNK,
            secure_channel::CARRIER_COPY_CHUNK,
        )
        .await?;
        anyhow::Ok(())
    };
    let result = pool_liveness::finish_with_liveness(watch, session).await;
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
    let (mut inner, mut driver) = quic_v2::open(
        carrier,
        channel,
        open_with_endpoint(
            settings,
            target.host.clone(),
            target.port,
            secure_channel::Transport::Udp,
            endpoint,
            channel,
        ),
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
    let (inner, mut driver) = quic_v2::open(
        carrier,
        channel,
        open_with_endpoint(
            settings,
            target.host.clone(),
            target.port,
            secure_channel::Transport::Udp,
            endpoint,
            channel,
        ),
    )
    .await?;
    if let Some(ticket) = carrier {
        ticket.opened();
    }
    let watch = carrier.and_then(|ticket| session_liveness(&mut driver, ticket));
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
    // Freeze wins when it is ready together with a stream error.
    let result = pool_liveness::finish_with_liveness(watch, async {
        tokio::select! {
            result = sending => result,
            result = receiving => result,
        }
    })
    .await;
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

#[cfg(test)]
#[path = "secure/probe_answer_tests.rs"]
mod probe_answer_tests;

// The enrolled Chrome-class QUIC client exists only with this feature.
#[cfg(all(test, feature = "chrome-like-quic"))]
#[path = "secure/hybrid_kx_quic_tests.rs"]
mod hybrid_kx_quic_tests;

#[cfg(all(test, feature = "chrome-like-quic", feature = "chrome-like-tls"))]
#[path = "secure/external_keystore_tests.rs"]
mod external_keystore_tests;
#[cfg(all(test, feature = "chrome-like-tls", unix))]
#[path = "secure/own_server_ech_tests.rs"]
mod own_server_ech_tests;

#[cfg(all(test, unix, feature = "chrome-like-quic", feature = "chrome-like-tls"))]
#[path = "secure/quic_driver_lifetime_tests.rs"]
mod quic_driver_lifetime_tests;
#[cfg(all(test, feature = "udp-quic-datagram"))]
#[path = "secure/voice_datagram_tests.rs"]
mod voice_datagram_tests;
