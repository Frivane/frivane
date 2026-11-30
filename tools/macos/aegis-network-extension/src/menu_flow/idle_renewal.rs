//! Application-launch trigger; normal certificate polling observes completion.
use super::*;

pub(super) fn request_once(
    runner: &mut dyn Runner,
    obs: &mut Observation,
    events: &mut Vec<String>,
) {
    let off = matches!(
        obs.native_status(),
        Some(NativeStatus::Disconnected | NativeStatus::Invalid)
    ) || matches!(&obs.profiles, Probe::Ok(profiles) if profiles.is_empty());
    let reachable = matches!(&obs.provider, Probe::Ok(_));
    if obs.idle_renew_requested || !off || !reachable || obs.identity_present != Some(true) {
        return;
    }
    // Remember before invoking: failures, busy and guarded are never retried.
    obs.idle_renew_requested = true;
    let run = runner.host(&HostVerb::IdleRenew, &mut |_| {});
    events.push(run.summary("idle-renew"));
}
