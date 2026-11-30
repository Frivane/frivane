//! The relay's own refusal of a requested target.
//!
//! Every enrolled carrier ends in the same inner device session. Its Open
//! status byte is read after that session is authenticated, so a refusal is the
//! relay's answer about the target: the carrier delivered it. A block page, a
//! decoy or a middlebox cannot produce one. The legacy tunnels answer the same
//! question in a response sealed with the tunnel token.

use super::RelayTunnelResponseError;
use aegis_core::TunnelStatus;

/// The authenticated relay answered Open with a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{relay} relay rejected target")]
pub(crate) struct TargetRefused {
    relay: &'static str,
}

/// Admit an Open only on status zero. `status` must come from inside the
/// authenticated inner session; `relay` names the surface in the error text.
pub(crate) fn admit_open(relay: &'static str, status: u8) -> Result<(), TargetRefused> {
    match status {
        0 => Ok(()),
        _ => Err(TargetRefused { relay }),
    }
}

/// Whether this attempt ended in an authenticated refusal of the target. Only
/// the typed errors count; an error that merely reads like one does not.
pub(super) fn observed(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.is::<TargetRefused>()
            || cause
                .downcast_ref::<RelayTunnelResponseError>()
                .is_some_and(|response| {
                    matches!(
                        response.status,
                        TunnelStatus::BadTarget | TunnelStatus::TransportUnavailable
                    )
                })
    })
}
