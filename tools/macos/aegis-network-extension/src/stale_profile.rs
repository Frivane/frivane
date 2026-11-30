//! `--rewrite-stale-profile`: the host's own decision about a profile an
//! older build saved.
//!
//! The menu asks for this without a click, so the host admits less than
//! `--save-profile --replace-existing` does: the one idle profile of this
//! provider only, still enabled, without on-demand, with the LAN choice the
//! menu saw, whose protocol flags this provider refuses and whose saved
//! payload is the one AEGIS writes. It is read from the same loaded manager
//! the save then modifies, so a choice made in System Settings since the menu
//! looked is not overwritten, and no profile is ever created.
use crate::{
    configuration::{saved_payload_is_known, LanAccess, PROVIDER_ID},
    host_lifecycle::HostCommand,
    manager::{listing, ProfileListing},
};
use objc2_network_extension::{NETunnelProviderManager, NETunnelProviderProtocol};
use std::net::IpAddr;

/// The host verb.
pub const REWRITE_STALE_FLAG: &str = "--rewrite-stale-profile";

/// `PROVIDER_ID RELAY_IP --lan allow|block`, in this order only.
pub(crate) fn parse(rest: &[&str]) -> Result<HostCommand, &'static str> {
    let [id, relay, "--lan", lan] = rest else {
        return Err("rewrite_operands_required");
    };
    if *id != PROVIDER_ID {
        return Err("provider_id_mismatch");
    }
    Ok(HostCommand::RewriteStaleProfile {
        relay: relay
            .parse::<IpAddr>()
            .map_err(|_| "numeric_relay_required")?,
        lan_access: LanAccess::from_value(lan).ok_or("lan_value_invalid")?,
    })
}

/// Whether `manager` is the profile the rewrite is for.
pub(crate) fn is_stale(manager: &NETunnelProviderManager, lan_access: LanAccess) -> bool {
    let known = unsafe { manager.protocolConfiguration() }
        .and_then(|protocol| protocol.downcast::<NETunnelProviderProtocol>().ok())
        .is_some_and(|protocol| saved_payload_is_known(&protocol));
    known && listed_stale(&listing(manager), lan_access)
}

fn listed_stale(listed: &ProfileListing, lan_access: LanAccess) -> bool {
    listed.enabled
        && !listed.on_demand_enabled
        && listed.lan_access == lan_access
        && listed.intent_error == Some("provider_shape_mismatch")
}

#[cfg(test)]
#[path = "stale_profile_tests.rs"]
mod tests;
