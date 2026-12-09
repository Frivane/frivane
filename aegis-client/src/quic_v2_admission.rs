//! Bind the opt-in to the installed signed public profile before any dial.
use aegis_core::{quic_v2_policy::Admission, Settings};
use anyhow::{ensure, Context};
use std::{path::Path, sync::Arc};

pub fn for_runtime(
    bundle: Option<&Path>,
    settings: &Settings,
) -> anyhow::Result<Option<Arc<Admission>>> {
    settings
        .relay
        .quic_v2
        .validate()
        .map_err(anyhow::Error::msg)?;
    if !settings.relay.quic_v2.enabled {
        return Ok(None);
    }
    let bundle = bundle.context("QUIC v2 requires an authenticated public bundle")?;
    let (public, digest, _) = crate::device_bundle_profile::load_snapshot(bundle)?;
    ensure!(
        public
            .transport
            .as_ref()
            .is_some_and(|p| p.quic_v2_fallback),
        "signed server profile does not allow QUIC v2"
    );
    // This verifies the protected profile pin, online issuance and exact route
    // against the same immutable bundle. A local config is not server consent.
    let (authenticated, _) =
        crate::device_bundle_profile::online::OnlineProfile::for_runtime(bundle, settings)?;
    ensure!(
        authenticated.digest() == digest,
        "QUIC v2 public profile changed during admission"
    );
    ensure!(
        settings.relay.carrier_failover.is_some(),
        "QUIC v2 requires network-aware carrier Brain"
    );
    Ok(Some(Arc::new(Admission::from_authenticated_profile(
        &settings.relay,
    ))))
}

/// The permission belongs to an enrolled QUIC/H2 pair in the signed pool.
pub fn validate_profile(
    profile: &crate::device_bundle_profile::PublicProfile,
) -> anyhow::Result<()> {
    if !profile
        .transport
        .as_ref()
        .is_some_and(|p| p.quic_v2_fallback)
    {
        return Ok(());
    }
    ensure!(
        profile.schema == "aegis_device_bundle_v4" && profile.enrollment.is_some(),
        "QUIC v2 permission requires an enrolled v4 profile"
    );
    let pool = profile
        .relay_endpoints
        .as_ref()
        .context("QUIC v2 requires a signed relay pool")?;
    let program = profile
        .carrier_program
        .as_ref()
        .context("QUIC v2 requires signed QUIC and direct H2 routes")?;
    use aegis_core::carrier_program::CarrierChannel;
    let paired = program
        .routes
        .iter()
        .filter(|r| r.channel == CarrierChannel::MasqueQuic)
        .any(|quic| {
            let Some(quic) = pool.get(quic.endpoint_index) else {
                return false;
            };
            program
                .routes
                .iter()
                .filter(|r| r.channel == CarrierChannel::DirectH2)
                .any(|h2| {
                    pool.get(h2.endpoint_index).is_some_and(|h2| {
                        h2.server == quic.server && h2.server_name == quic.server_name
                    })
                })
        });
    ensure!(
        paired && profile.effective_carrier_failover().is_some(),
        "QUIC v2 requires a same-server H2 control and carrier Brain"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    mod profile_tests;
    use super::*;
    #[test]
    fn quic_v2_default_off_and_local_flag_cannot_authorize() {
        let mut settings = Settings::default();
        assert!(!settings.relay.quic_v2.enabled);
        assert!(for_runtime(None, &settings).unwrap().is_none());
        settings.relay.quic_v2.enabled = true;
        assert!(for_runtime(None, &settings).is_err());
        assert!(settings.relay.quic_v2_runtime.is_none());
    }
    #[test]
    fn quic_v2_admission_is_not_serializable_and_binds_route_and_threshold() {
        let mut relay = aegis_core::RelaySettings::default();
        relay.quic_v2.enabled = true;
        let admission = Arc::new(Admission::from_authenticated_profile(&relay));
        relay.quic_v2_runtime = Some(admission.clone());
        assert!(admission.permits(&relay));
        let bytes = serde_json::to_vec(&relay).unwrap();
        let restored: aegis_core::RelaySettings = serde_json::from_slice(&bytes).unwrap();
        assert!(restored.quic_v2_runtime.is_none());
        relay.server_name = "another.test".into();
        assert!(!admission.permits(&relay));
        relay.server_name = restored.server_name;
        relay.quic_v2.initial_timeouts = 1;
        assert!(!admission.permits(&relay));
    }
}
