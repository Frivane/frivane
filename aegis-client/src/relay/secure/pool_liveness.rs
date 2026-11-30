//! A pooled connection owns its PING supervisor; streams only subscribe.

use super::*;
use aegis_core::brain::carrier_failover::CarrierSignal;
use std::sync::{Arc, Mutex};
use tokio::sync::{watch, Notify};

type Frozen = Pin<Box<dyn Future<Output = CarrierSignal> + Send>>;

pub(super) struct Monitor {
    task: Mutex<Option<Driver>>,
    signal: watch::Sender<Option<CarrierSignal>>,
    /// A session subscribed.
    joined: Arc<Notify>,
}

impl Default for Monitor {
    fn default() -> Self {
        Self {
            task: Mutex::new(None),
            signal: watch::channel(None).0,
            joined: Arc::new(Notify::new()),
        }
    }
}

impl Monitor {
    fn start(
        &self,
        shared: &SharedOuter,
        policy: super::super::carrier_failover::Liveness,
        ticket: super::super::carrier_failover::Ticket,
    ) {
        let mut task = self.task.lock().unwrap_or_else(|error| error.into_inner());
        if task.is_some() {
            return;
        }
        let Some(ping) = shared
            .ping
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take()
        else {
            return;
        };
        let signal = self.signal.clone();
        let joined = Arc::clone(&self.joined);
        let state = Arc::clone(&shared.state);
        let connection = shared.driver.0.abort_handle();
        // No Arc<SharedOuter> is captured: the connection owns this task,
        // which ends on retirement/drop without a reference cycle.
        *task = Some(Driver(tokio::spawn(async move {
            let frozen = supervise(ping, policy, ticket, &signal, &joined).await;
            state.store(CONNECTION_FAILED, Ordering::Release);
            signal.send_replace(Some(frozen));
            connection.abort();
        })));
    }

    fn subscribe(&self) -> Frozen {
        let mut signal = self.signal.subscribe();
        self.joined.notify_one();
        Box::pin(async move {
            loop {
                if let Some(frozen) = *signal.borrow_and_update() {
                    return frozen;
                }
                if signal.changed().await.is_err() {
                    return std::future::pending().await;
                }
            }
        })
    }
}

/// One PING. `Some` is the freeze of a connection that did not answer it; a
/// closed connection stops probing.
pub(super) async fn probe(
    ping: &mut h2::PingPong,
    policy: &super::super::carrier_failover::Liveness,
    ticket: &super::super::carrier_failover::Ticket,
) -> Option<CarrierSignal> {
    let started = tokio::time::Instant::now();
    match tokio::time::timeout(policy.timeout, ping.ping(h2::Ping::opaque())).await {
        Ok(Ok(_)) => {
            if started.elapsed() >= policy.collapse {
                ticket.degraded(CarrierSignal::ThroughputCollapse);
            }
            None
        }
        Ok(Err(_)) => std::future::pending().await,
        Err(_) => Some(CarrierSignal::SessionFreeze),
    }
}

/// Probe while a session is open. A connection with no session is idle: it
/// gets no frame, so it still ages out of the pool in silence.
async fn supervise(
    mut ping: h2::PingPong,
    policy: super::super::carrier_failover::Liveness,
    ticket: super::super::carrier_failover::Ticket,
    signal: &watch::Sender<Option<CarrierSignal>>,
    joined: &Notify,
) -> CarrierSignal {
    loop {
        while signal.receiver_count() == 0 {
            joined.notified().await;
        }
        tokio::time::sleep(policy.interval).await;
        if signal.receiver_count() == 0 {
            continue;
        }
        if let Some(frozen) = probe(&mut ping, &policy, &ticket).await {
            return frozen;
        }
    }
}

pub(super) fn watch(
    driver: &mut CarrierDriver,
    carrier: Option<&super::super::carrier_failover::Ticket>,
) -> Option<Frozen> {
    let ticket = carrier?;
    let policy = ticket.liveness()?;
    match &driver.kept {
        Some(shared) => {
            shared.monitor.start(shared, policy, ticket.clone());
            Some(shared.monitor.subscribe())
        }
        None => Some(Box::pin(watch_liveness(
            driver.take_ping()?,
            policy,
            ticket.clone(),
        ))),
    }
}
