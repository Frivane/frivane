//! Delivery of the relay's refusal of a requested target.
//!
//! A refused Open ends the device session with a status byte and a TLS
//! close_notify, both already written to the carrier. Carriers that pump that
//! session through a local duplex must still move those bytes to the peer;
//! dropping the pump with the session would turn the refusal into a broken
//! carrier on the client.

use std::future::Future;
use std::time::Duration;
use tokio::sync::oneshot;

/// Context of the error that ends a session whose target the relay refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TargetRefused;

impl std::fmt::Display for TargetRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("relay refused the target")
    }
}

impl TargetRefused {
    pub(super) fn ended(error: &anyhow::Error) -> bool {
        error.is::<Self>()
    }
}

/// The session side of a duplex pump, and the two ends the pump keeps.
pub(super) struct Delivery {
    stop_uplink: oneshot::Sender<()>,
    delivered: oneshot::Receiver<()>,
}

pub(super) struct Pump {
    /// Resolves once the refusal is final: the session no longer reads.
    pub uplink_stopped: oneshot::Receiver<()>,
    /// Sent by the downlink after it finished the carrier's send half.
    pub delivered: oneshot::Sender<()>,
}

pub(super) fn channel() -> (Delivery, Pump) {
    let (stop_uplink, uplink_stopped) = oneshot::channel();
    let (delivered_tx, delivered) = oneshot::channel();
    (
        Delivery {
            stop_uplink,
            delivered,
        },
        Pump {
            uplink_stopped,
            delivered: delivered_tx,
        },
    )
}

impl Delivery {
    /// Run the session. After a refused target, stop the uplink and wait at
    /// most `limit` for the downlink to finish; the refusal is returned either
    /// way. Every other result is returned at once, as without this wrapper.
    pub(super) async fn serve(
        self,
        limit: Duration,
        session: impl Future<Output = anyhow::Result<()>>,
    ) -> anyhow::Result<()> {
        let result = session.await;
        if result.as_ref().is_err_and(TargetRefused::ended) {
            let _ = self.stop_uplink.send(());
            let _ = tokio::time::timeout(limit, self.delivered).await;
        }
        result
    }
}

#[cfg(test)]
#[path = "target_refusal_tests.rs"]
mod tests;
