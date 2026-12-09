//! Explicit client receive limits. An accidental server reuse is inert.
use super::TransportConfig;
use crate::{VarInt, transport_parameters::TransportParameters};

impl TransportConfig {
    /// Set the client's local ACK deadline (milliseconds) and receive windows
    /// in TP order: locally initiated bidi, remotely initiated bidi, uni.
    /// The peer's ACK deadline and server receive limits are never changed.
    pub fn firefox_receive_limits(
        &mut self,
        max_ack_delay_ms: u16,
        windows: [VarInt; 3],
    ) -> Result<&mut Self, &'static str> {
        if max_ack_delay_ms == 0 || max_ack_delay_ms >= 1 << 14 {
            return Err("max_ack_delay must be 1..16383 milliseconds");
        }
        self.firefox_receive_limits = Some((max_ack_delay_ms.into(), windows));
        Ok(self)
    }

    pub(crate) fn apply_firefox_receive_limits(
        &self,
        mut params: TransportParameters,
        client: bool,
    ) -> TransportParameters {
        if let Some((ack, [local, remote, uni])) = self.firefox_receive_limits.filter(|_| client) {
            params.max_ack_delay = ack;
            params.initial_max_stream_data_bidi_local = local;
            params.initial_max_stream_data_bidi_remote = remote;
            params.initial_max_stream_data_uni = uni;
        }
        params
    }
}
