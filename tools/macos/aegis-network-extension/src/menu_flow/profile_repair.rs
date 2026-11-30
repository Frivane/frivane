//! One profile rewrite per application launch, after an update.
//!
//! A profile saved by an older build may no longer carry the full-wide shape.
//! Connect rewrites such a profile, but a start from System Settings or
//! `scutil` has no host in front of it and is refused by the provider until
//! somebody does. This is Connect's own rewrite (the saved LAN choice, the
//! provider's signed terms), without a connection and through
//! `--rewrite-stale-profile`: the host reads the profile again and refuses it
//! when anything checked here no longer holds (`stale_profile`).
use super::*;
use crate::host_lifecycle::ProfileLine;

/// The one profile the launch may rewrite. The save leaves the profile
/// enabled with on-demand off, so a profile that is not selected (another VPN
/// may be) or that has on-demand on is somebody's choice and stays.
fn candidate(obs: &Observation) -> Option<&ProfileLine> {
    let Probe::Ok(profiles) = &obs.profiles else {
        return None;
    };
    let [profile] = profiles.as_slice() else {
        return None;
    };
    let idle = matches!(
        NativeStatus::from_raw(profile.native_vpn_status),
        NativeStatus::Disconnected | NativeStatus::Invalid
    );
    (!profile.intent_valid && profile.enabled && !profile.on_demand_enabled && idle)
        .then_some(profile)
}

/// The provider that answers is this build's and runs no session.
fn provider_ready(obs: &Observation) -> bool {
    matches!(obs.extension, ExtensionState::Enabled { .. })
        && obs.app_build.is_some()
        && obs.app_build.as_deref() == obs.extension_build()
        && matches!(&obs.provider, Probe::Ok(status) if status.session_phase == "none")
        && obs.identity_present == Some(true)
}

pub(super) fn rewrite_once(
    runner: &mut dyn Runner,
    obs: &mut Observation,
    events: &mut Vec<String>,
) {
    if obs.profile_rewrite_requested
        || !obs.in_applications
        || obs.activity.is_some()
        || !provider_ready(obs)
    {
        return;
    }
    let Some(lan_access) = candidate(obs).map(|profile| profile.lan_access) else {
        return;
    };
    // Remember before invoking: a refusal is never retried in this launch.
    // It stays in the event log; Connect rewrites the profile as before.
    obs.profile_rewrite_requested = true;
    if let Ok(relay) = held_relay(runner, events) {
        step(
            runner,
            &HostVerb::RewriteStaleProfile { relay, lan_access },
            events,
        );
    }
}
