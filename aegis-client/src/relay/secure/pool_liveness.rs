//! Shared liveness effects used by the mobile scheduler and standalone probes.
use super::*;
use aegis_core::brain::carrier_failover::CarrierSignal;

pub(super) fn freeze(state: &std::sync::atomic::AtomicU8, connection: &tokio::task::AbortHandle) {
    state.store(CONNECTION_FAILED, Ordering::Release);
    connection.abort();
}

pub(super) fn note_freeze(notes: &tokio::sync::watch::Sender<LivenessNote>) {
    let _ = notes.send(LivenessNote::Freeze);
}

/// Tell subscribers about the freeze, then fail the connection.
/// `send` wakes them before `abort` wakes the driver, so on the current-thread
/// scheduler they observe `Freeze` before the driver drop closes the stream.
pub(super) fn publish_freeze(
    notes: &tokio::sync::watch::Sender<LivenessNote>,
    state: &std::sync::atomic::AtomicU8,
    connection: &tokio::task::AbortHandle,
) {
    note_freeze(notes);
    freeze(state, connection);
}

/// The liveness signal wins when it is ready in the same poll as the session.
/// A frozen carrier must surface `session_freeze`, not the stream's broken pipe.
pub(super) async fn finish_with_liveness<T>(
    watch: Option<impl std::future::Future<Output = CarrierSignal>>,
    session: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    let Some(watch) = watch else {
        return session.await;
    };
    tokio::select! {
        biased;
        signal = watch => Err(CarrierFrozen(signal).into()),
        result = session => result,
    }
}

pub(super) async fn probe(
    ping: &mut h2::PingPong,
    policy: &super::super::carrier_failover::Liveness,
    ticket: &super::super::carrier_failover::Ticket,
) -> Option<CarrierSignal> {
    let started = tokio::time::Instant::now();
    match tokio::time::timeout(policy.timeout, ping.ping(h2::Ping::opaque())).await {
        Ok(Ok(_)) => {
            if started.elapsed() >= policy.collapse {
                super::super::explain::liveness(false, started.elapsed(), policy.collapse);
                ticket.degraded(CarrierSignal::ThroughputCollapse);
            }
            None
        }
        Ok(Err(_)) => std::future::pending().await,
        Err(_) => {
            super::super::explain::liveness(true, started.elapsed(), policy.timeout);
            Some(CarrierSignal::SessionFreeze)
        }
    }
}

#[cfg(test)]
#[path = "pool_liveness_tests.rs"]
mod tests;
