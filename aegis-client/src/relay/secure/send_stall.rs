//! A bound on waiting for HTTP/2 send window (coordinator decision after
//! x64-live-26, 13 Dec 2026).
//!
//! A stream that has data to send waits for window the relay grants. If the
//! relay stops granting it — its process stalls, or the connection window is
//! used up — the wait had no end: the flow hung, and new flows reused the
//! same connection. Now a stream that has waited [`SEND_STALL`] for window,
//! while no stream of the same connection sent anything in that time, fails,
//! and its connection is marked failed: the pool takes no new stream on it,
//! the carrier loop counts a carrier failure, and the next flows dial a fresh
//! connection or the next family. If the connection also received nothing in
//! that time, the relay is gone: its HTTP/2 task is aborted, so every stream
//! on it fails at once. If it is still receiving, streams already on it (a
//! download, say) run to their end.
//!
//! A slow target that holds back one stream while others on the connection
//! send does not trip this: their progress moves the deadline.
//!
//! The deadline counts from the last time the window moved, not from the
//! start of the upload. A target reading ~1 KB/s still meets it: the relay
//! re-opens window only after a third of it is used (h2), ~43 KiB of a
//! 128 KiB window, which at that rate is ~43 s. So before giving up the
//! stream asks the relay for a PING (review r3, N2). An answer within a third
//! of the limit means the relay is alive and only its target is slow: the
//! connection takes no new stream, and this one keeps waiting. While the
//! liveness watch holds the PING handle, that watch judges a frozen relay
//! itself. A stream that gives up ends with [`SendStalled`], and the Brain
//! learns nothing from it: it says nothing about the carrier family.
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::time::{Instant, Sleep};

/// How long a stream may wait for send window with no send progress on its
/// connection before the connection is given up.
pub(crate) const SEND_STALL: Duration = Duration::from_secs(15);

/// The send ended: no window for the limit, and the relay did not answer a
/// PING either. Not a sample for the Brain (review r3, N2).
#[derive(Debug)]
pub(crate) struct SendStalled(&'static str);

impl std::fmt::Display for SendStalled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for SendStalled {}

pub(crate) fn stalled(message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, SendStalled(message))
}

/// Whether `error` is a send that stalled (see [`SendStalled`]).
pub(crate) fn observed(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.is::<SendStalled>()
            || cause
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::get_ref)
                .is_some_and(|inner| inner.is::<SendStalled>())
    })
}

/// Whether the relay answers a PING within a third of [`SEND_STALL`].
pub(crate) async fn relay_answers(ping: Option<&mut h2::PingPong>) -> bool {
    let Some(ping) = ping else {
        return false;
    };
    let wait = SEND_STALL / 3;
    matches!(
        tokio::time::timeout(wait, ping.ping(h2::Ping::opaque())).await,
        Ok(Ok(_))
    )
}

/// What asking the relay for a PING did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Probe {
    /// A PING is on its way; [`ConnectionSend::answered`] records its answer.
    Sent,
    /// The liveness watch holds the PING handle and pings on its own.
    Busy,
}

type Pinger = Box<dyn Fn() -> Probe + Send + Sync>;

/// Send progress of one carrier connection, shared by its streams.
pub(crate) struct ConnectionSend {
    born: Instant,
    /// Milliseconds after `born` of the last write any stream completed.
    last_ms: AtomicU64,
    state: Arc<AtomicU8>,
    abort: OnceLock<tokio::task::AbortHandle>,
    /// When the connection last received bytes (TLS records), if known.
    last_recv: Option<Arc<std::sync::Mutex<Instant>>>,
    pinger: OnceLock<Pinger>,
    /// When the relay last answered such a PING.
    answer: std::sync::Mutex<Option<Instant>>,
    id: u64,
}

impl ConnectionSend {
    pub(crate) fn new(
        state: Arc<AtomicU8>,
        last_recv: Option<Arc<std::sync::Mutex<Instant>>>,
        id: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            born: Instant::now(),
            last_ms: AtomicU64::new(0),
            state,
            abort: OnceLock::new(),
            last_recv,
            pinger: OnceLock::new(),
            answer: std::sync::Mutex::new(None),
            id,
        })
    }

    /// The connection's HTTP/2 task, aborted when the connection stalls.
    pub(crate) fn set_abort(&self, abort: tokio::task::AbortHandle) {
        let _ = self.abort.set(abort);
    }

    /// How a stalled stream asks the relay for a PING.
    pub(crate) fn set_pinger(&self, pinger: Pinger) {
        let _ = self.pinger.set(pinger);
    }

    fn probe(&self) -> Option<Probe> {
        self.pinger.get().map(|pinger| pinger())
    }

    /// The relay answered a PING sent for a stalled stream.
    pub(crate) fn answered(&self) {
        *self
            .answer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(Instant::now());
    }

    fn answered_since(&self, moment: Instant) -> bool {
        self.answer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .is_some_and(|answer| answer >= moment)
    }

    /// The relay is alive but grants no window: its target is slow. New
    /// flows go to another connection; streams on this one keep waiting.
    fn close_to_new_streams(&self) {
        self.state
            .store(super::CONNECTION_FAILED, Ordering::Release);
    }

    fn note(&self) {
        let ms = Instant::now()
            .saturating_duration_since(self.born)
            .as_millis() as u64;
        self.last_ms.fetch_max(ms, Ordering::AcqRel);
    }

    fn last(&self) -> Instant {
        self.born + Duration::from_millis(self.last_ms.load(Ordering::Acquire))
    }

    fn give_up(&self, waited: Duration, limit: Duration) {
        super::super::explain::send_stall(self.id, waited);
        self.state
            .store(super::CONNECTION_FAILED, Ordering::Release);
        let receiving = self.last_recv.as_ref().is_some_and(|last| {
            let last = *last.lock().unwrap_or_else(|poison| poison.into_inner());
            Instant::now().saturating_duration_since(last) < limit
        });
        if !receiving {
            if let Some(abort) = self.abort.get() {
                abort.abort();
            }
        }
    }
}

/// One stream's watch over its wait for send window.
pub(crate) struct SendWatch {
    connection: Arc<ConnectionSend>,
    limit: Duration,
    began: Option<Instant>,
    /// When this wait asked the relay for a PING.
    probed: Option<Instant>,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl SendWatch {
    pub(crate) fn new(connection: Arc<ConnectionSend>) -> Self {
        Self::with_limit(connection, SEND_STALL)
    }

    pub(crate) fn with_limit(connection: Arc<ConnectionSend>, limit: Duration) -> Self {
        Self {
            connection,
            limit,
            began: None,
            probed: None,
            sleep: None,
        }
    }

    /// The stream wrote `n` bytes (or wrote nothing and was not waiting).
    pub(crate) fn wrote(&mut self, n: usize) {
        if n > 0 {
            self.connection.note();
        }
        self.began = None;
        self.probed = None;
        self.sleep = None;
    }

    /// The stream's write is waiting. Returns an error once the connection
    /// has stalled; otherwise arms the deadline on `cx` and returns `Ok`.
    pub(crate) fn waiting(&mut self, cx: &mut Context<'_>) -> std::io::Result<()> {
        let mut began = *self.began.get_or_insert_with(Instant::now);
        loop {
            let deadline = match self.probed {
                Some(at) => at + self.limit / 3,
                None => began.max(self.connection.last()) + self.limit,
            };
            let now = Instant::now();
            if now >= deadline {
                let alive = match self.probed.take() {
                    Some(at) => self.connection.answered_since(at),
                    None => match self.connection.probe() {
                        Some(Probe::Sent) => {
                            self.probed = Some(now);
                            continue;
                        }
                        Some(Probe::Busy) => true,
                        None => false,
                    },
                };
                if alive {
                    self.connection.close_to_new_streams();
                    began = now;
                    self.began = Some(now);
                    continue;
                }
                let waited = now.saturating_duration_since(began);
                self.connection.give_up(waited, self.limit);
                self.began = None;
                self.sleep = None;
                return Err(stalled(
                    "carrier connection could not send: no HTTP/2 window",
                ));
            }
            let sleep = self
                .sleep
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
            if sleep.deadline() != deadline {
                sleep.as_mut().reset(deadline);
            }
            if sleep.as_mut().poll(cx).is_pending() {
                return Ok(());
            }
        }
    }
}

/// Pass one write's outcome through `watch`: a write that has waited too
/// long becomes the stall error.
pub(crate) fn observe(
    watch: Option<&mut SendWatch>,
    written: Poll<std::io::Result<usize>>,
    cx: &mut Context<'_>,
) -> Poll<std::io::Result<usize>> {
    let Some(watch) = watch else {
        return written;
    };
    match &written {
        Poll::Ready(Ok(n)) => watch.wrote(*n),
        Poll::Ready(Err(_)) => watch.wrote(0),
        Poll::Pending => {
            if let Err(error) = watch.waiting(cx) {
                return Poll::Ready(Err(error));
            }
        }
    }
    written
}

#[cfg(test)]
#[path = "send_stall_tests.rs"]
mod tests;
