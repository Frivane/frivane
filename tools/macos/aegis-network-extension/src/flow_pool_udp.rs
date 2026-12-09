//! Select the outer connection pool for application TCP and UDP traffic.
use super::{FlowPool, PoolState};
use aegis_core::secure_channel::Transport;
use std::sync::Arc;
use std::sync::Mutex;
use tokio::sync::Notify;

pub(crate) struct TrafficPools {
    tcp: Arc<FlowPool>,
    udp: Arc<FlowPool>,
}

impl TrafficPools {
    pub(crate) fn new(tcp: Arc<FlowPool>) -> Self {
        // Both directions keep the same session admission and window budget.
        // Only outer TCP delivery queues and their connection state separate.
        let udp = if cfg!(feature = "udp-flow-isolation") {
            Arc::new(FlowPool {
                peer: tcp.peer,
                interface: tcp.interface.clone(),
                crypto: tcp.crypto.clone(),
                limiter: tcp.limiter.clone(),
                gate: tcp.gate.clone(),
                pins: tcp.pins.clone(),
                pin: tcp.pin,
                limits: tcp.limits,
                state: Mutex::new(PoolState::default()),
                changed: Notify::new(),
                window: tcp.window.clone(),
            })
        } else {
            tcp.clone()
        };
        Self { tcp, udp }
    }

    #[cfg(test)]
    pub(crate) fn tcp(&self) -> &Arc<FlowPool> {
        &self.tcp
    }

    pub(crate) fn for_transport(&self, transport: Transport) -> &Arc<FlowPool> {
        match transport {
            Transport::Tcp => &self.tcp,
            Transport::Udp => &self.udp,
        }
    }
}

#[cfg(feature = "udp-quic-datagram")]
impl FlowPool {
    pub(crate) fn udp_epoch(&self) -> (crate::provider_session_body::EpochPins, u64) {
        (self.pins.clone(), self.pin)
    }

    pub(crate) fn udp_route(
        self: &Arc<Self>,
        crypto: Arc<super::PreparedCryptoInputs>,
    ) -> std::io::Result<Arc<Self>> {
        crypto.direct_peer(crypto.pinned_peer()?)?;
        Ok(Arc::new(Self {
            peer: crypto.pinned_peer()?,
            interface: self.interface.clone(),
            crypto,
            limiter: self.limiter.clone(),
            gate: self.gate.clone(),
            pins: self.pins.clone(),
            pin: self.pin,
            limits: self.limits,
            state: Mutex::new(PoolState::default()),
            changed: Notify::new(),
            window: self.window.clone(),
        }))
    }
}
