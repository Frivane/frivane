//! The transport a session event names.
//!
//! An enrolled profile plans one family (`grpc_stream`, or `grpc_datagram`
//! for UDP) and the signed carrier program puts some endpoints on another
//! carrier. The planned family stays the learning key; an event names what
//! was on the wire.

use super::RelayOutcome;
use aegis_core::carrier_program::CarrierChannel;
use aegis_core::TunnelTransportFamily;

pub(super) fn family(
    planned: TunnelTransportFamily,
    channel: Option<CarrierChannel>,
) -> TunnelTransportFamily {
    match channel {
        Some(CarrierChannel::MasqueQuic) => TunnelTransportFamily::MasqueDerived,
        Some(CarrierChannel::HttpsWs) => TunnelTransportFamily::HttpsWs,
        _ => planned,
    }
}

/// `outcome` as events report it.
pub(super) fn outcome(outcome: &RelayOutcome, channel: Option<CarrierChannel>) -> RelayOutcome {
    RelayOutcome {
        transport: family(outcome.transport, channel),
        ..outcome.clone()
    }
}
