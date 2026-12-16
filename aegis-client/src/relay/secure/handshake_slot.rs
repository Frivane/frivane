//! The queue that keeps this client inside the relay's budget of concurrent
//! device handshakes.
//!
//! The relay admits `AdmissionLimits::max_handshakes_per_peer` (16 by
//! default) device handshakes per client address at once and resets the
//! stream of every one past it. A page opens about twenty connections at
//! once, and on a 250-400 ms mobile path all of them are in their handshake
//! together, so each flow takes a slot for its relay before the outer dial.
//!
//! The relay counts a handshake only until it has read our last flight, but
//! it answers Open only after it has reached the target. A flow to a silent
//! address used to keep its slot for all of that: sixteen such flows held
//! every new flow for about five seconds, forty for fifteen, and a hundred
//! stopped new flows altogether. Each flow now gives its slot back when the
//! relay has most likely read that flight: the handshake's own duration after
//! it, at least [`ESTIMATE_FLOOR`].
//!
//! If the estimate is wrong, or another device behind the same address takes
//! places, the relay refuses a handshake before it has sent anything on the
//! stream. Such a flow has sent no data yet: it waits [`RETRY_PAUSE`] and
//! tries once more, and the relay's slots go back to the Open answer for the
//! rest of this client's life.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::AsyncReadExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// Places kept free for another device behind the same address.
const SPARE: usize = 4;
/// On a fast path the relay may still be scheduling the handshake's end.
const ESTIMATE_FLOOR: std::time::Duration = std::time::Duration::from_millis(100);
/// Wait before the one retry of a handshake the relay refused for its budget.
pub(super) const RETRY_PAUSE: std::time::Duration = std::time::Duration::from_millis(500);

fn slots_per_relay() -> usize {
    aegis_core::secure_channel::AdmissionLimits::default()
        .max_handshakes_per_peer
        .saturating_sub(SPARE)
        .max(1)
}

#[derive(Clone)]
struct Relay {
    slots: Arc<Semaphore>,
    /// Cleared for good by the first refusal for the budget.
    estimate: Arc<AtomicBool>,
}

impl Relay {
    fn of(server: &str) -> Self {
        type Relays = std::collections::HashMap<String, Relay>;
        static RELAYS: std::sync::LazyLock<Mutex<Relays>> =
            std::sync::LazyLock::new(Default::default);
        let limit = slots_per_relay();
        let mut relays = RELAYS.lock().unwrap_or_else(|error| error.into_inner());
        if relays.len() >= 64 {
            // Keep relays with a handshake in flight and those whose estimate
            // is off: forgetting them would turn it back on.
            relays.retain(|_, relay| {
                relay.slots.available_permits() < limit || !relay.estimate.load(Ordering::Acquire)
            });
        }
        relays
            .entry(server.to_owned())
            .or_insert_with(|| Relay {
                slots: Arc::new(Semaphore::new(limit)),
                estimate: Arc::new(AtomicBool::new(true)),
            })
            .clone()
    }
}

/// One flow's place in the relay's handshake budget.
pub(super) struct HandshakeSlot {
    estimate: Arc<AtomicBool>,
    held: Mutex<Option<OwnedSemaphorePermit>>,
}

impl HandshakeSlot {
    /// Queue here, before any clock of the attempt starts. The place is given
    /// back by [`Self::open_status`] or when the attempt is dropped.
    pub(super) async fn take(server: &str) -> anyhow::Result<Self> {
        use anyhow::Context as _;
        let relay = Relay::of(server);
        #[cfg(windows)]
        let queued = Instant::now();
        let held = relay
            .slots
            .acquire_owned()
            .await
            .context("relay handshake queue closed")?;
        #[cfg(windows)]
        if queued.elapsed() >= std::time::Duration::from_millis(200) {
            crate::windows_path_events::note_global(format_args!(
                "handshake slot waited ms={} estimate={}",
                queued.elapsed().as_millis(),
                relay.estimate.load(Ordering::Acquire)
            ));
        }
        Ok(Self {
            estimate: relay.estimate,
            held: Mutex::new(Some(held)),
        })
    }

    fn release(&self) {
        self.held
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
    }

    /// The relay refused a handshake for its budget: from now on this relay's
    /// places are given back only with the Open answer.
    pub(super) fn refused(&self) {
        #[cfg(windows)]
        crate::windows_path_events::note_global(format_args!(
            "handshake refused for the relay budget; estimate off"
        ));
        self.estimate.store(false, Ordering::Release);
    }

    /// Wait for the relay's answer to Open. `finished` is when our last flight
    /// of the inner handshake was sent and `took` what the handshake took.
    pub(super) async fn open_status(
        &self,
        inner: &mut (impl tokio::io::AsyncRead + Unpin),
        finished: Instant,
        took: std::time::Duration,
    ) -> std::io::Result<u8> {
        let answer = inner.read_u8();
        tokio::pin!(answer);
        if self.estimate.load(Ordering::Acquire) {
            let likely = finished + took.max(ESTIMATE_FLOOR);
            if let Ok(status) = tokio::time::timeout_at(likely, &mut answer).await {
                self.release();
                return status;
            }
            self.release();
        }
        let status = answer.await;
        self.release();
        status
    }

    #[cfg(test)]
    pub(super) fn estimating(server: &str) -> bool {
        Relay::of(server).estimate.load(Ordering::Acquire)
    }
}

/// The relay reset the stream of an inner handshake before it sent anything
/// on it. That is how it refuses a handshake past its budget: the relay
/// itself is up and answers other streams. A lost connection is not this.
pub(super) fn refused_for_budget(error: &std::io::Error, answered: bool) -> bool {
    if answered {
        return false;
    }
    let mut cause: Option<&(dyn std::error::Error + 'static)> = error
        .get_ref()
        .map(|inner| inner as &(dyn std::error::Error + 'static));
    while let Some(error) = cause {
        if let Some(error) = error.downcast_ref::<h2::Error>() {
            return error.is_reset() && error.is_remote();
        }
        if let Some(error) = error.downcast_ref::<quinn::ReadError>() {
            return matches!(error, quinn::ReadError::Reset(_));
        }
        if let Some(error) = error.downcast_ref::<quinn::WriteError>() {
            return matches!(error, quinn::WriteError::Stopped(_));
        }
        // An io::Error's source() skips the error it carries.
        cause = match error.downcast_ref::<std::io::Error>() {
            Some(io) => io
                .get_ref()
                .map(|inner| inner as &(dyn std::error::Error + 'static)),
            None => error.source(),
        };
    }
    false
}

/// Notes whether the relay has sent anything on the carrier.
pub(super) struct Answered {
    pub(super) inner: super::TrafficCarrier,
    pub(super) answered: Arc<AtomicBool>,
}

impl tokio::io::AsyncRead for Answered {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.answered.store(true, Ordering::Release);
        }
        result
    }
}

impl tokio::io::AsyncWrite for Answered {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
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

#[cfg(test)]
#[path = "handshake_slot_tests.rs"]
mod tests;
