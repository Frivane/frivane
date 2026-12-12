//! Fleet crypto is prepared exclusively from the identity claim's retained PEM.
use super::{record::refused, HeldFleet, PreparedFleet};
use crate::{
    app_group::CapturedAppGroupInputs, bound_relay_policy::BoundRelayPolicy,
    prepared_crypto::PreparedCryptoInputs,
};
use aegis_client::own_fleet::State;
use aegis_core::{carrier_program::CarrierChannel, own_fleet::Server};
use std::{io, net::SocketAddr, path::Path};

pub(crate) struct ProviderFleet {
    pub(crate) prepared: PreparedFleet<usize>,
    pub(crate) candidates: Vec<Option<PreparedCryptoInputs>>,
    pub(crate) pins: Vec<SocketAddr>,
}

fn held_roots(state: &State, public: &[Vec<u8>; 4], now: u64) -> io::Result<HeldFleet> {
    if state.binding.profile_sha256
        != aegis_client::public_profile_file::profile_digest_bytes(public)
        || state.binding.device_ca_sha256
            != aegis_client::own_fleet::ca_digest(&public[3]).map_err(|_| refused())?
    {
        return Err(refused());
    }
    let held = HeldFleet::admit(&state.binding, state.clone(), now).map_err(|_| refused())?;
    let outer = aegis_client::own_fleet::ca_digest(&public[1]).map_err(|_| refused())?;
    let inner = aegis_client::own_fleet::ca_digest(&public[2]).map_err(|_| refused())?;
    let fleet = state.verify(now).map_err(|_| refused())?;
    fleet.require_direct_topology().map_err(|_| refused())?;
    if fleet.servers().len() > crate::leak_guard::MAX_RELAY_PINS
        || fleet
            .servers()
            .iter()
            .any(|server| server.outer_ca_sha256 != outer || server.inner_ca_sha256 != inner)
    {
        return Err(refused());
    }
    Ok(held)
}

pub(crate) fn project(policy: &mut BoundRelayPolicy, server: &Server) -> io::Result<()> {
    let relay = &mut policy.settings.relay;
    aegis_client::own_fleet::validate_template(relay).map_err(|_| refused())?;
    if relay.endpoint_bandit.is_some()
        || relay.masque_server.is_some()
        || relay.endpoints.iter().any(|endpoint| {
            endpoint.masque_server.is_some() || endpoint.masque_server_name.is_some()
        })
        || relay.carrier_program.as_ref().is_some_and(|program| {
            program
                .routes
                .iter()
                .any(|route| route.channel == CarrierChannel::MasqueQuic)
        })
    {
        return Err(refused());
    }
    if (relay.ech_config_list.is_some() || relay.ech_config_list_base64.is_some())
        && relay.server_name != server.outer_server_name
    {
        return Err(refused());
    }
    // FullWide rejects loopback, scoped, tunnel-local and multicast destinations.
    let signed = policy.macos_packet.as_ref().ok_or_else(refused)?;
    let admitted =
        crate::policy::FullWide::new(server.relay.ip(), signed.dns_servers.clone(), signed.mtu);
    #[cfg(test)]
    let admitted = admitted.or_else(|error| {
        if policy.template_peer.ip().is_loopback() {
            crate::policy::FullWide::for_test_loopback(
                server.relay.ip(),
                signed.dns_servers.clone(),
                signed.mtu,
            )
        } else {
            Err(error)
        }
    });
    admitted.map_err(|_| refused())?;
    relay.server = server.relay.to_string();
    relay.server_name = server.outer_server_name.clone();
    relay.inner_tls.as_mut().ok_or_else(refused)?.server_name = server.inner_server_name.clone();
    for endpoint in &mut relay.endpoints {
        endpoint.server = relay.server.clone();
        endpoint.server_name = relay.server_name.clone();
    }
    Ok(())
}

/// Template/root admission has no filesystem effects. Paths are placeholders
/// for the pure policy constructor and are never opened here.
pub(crate) fn validate(state: &State, public: &[Vec<u8>; 4], now: u64) -> io::Result<()> {
    let held = held_roots(state, public, now)?;
    held.prepare(now, |server| {
        let mut policy =
            BoundRelayPolicy::from_snapshot(public.clone(), None, Path::new("/"), Path::new("/"))?;
        project(&mut policy, server)?;
        Ok(())
    })
    .map_err(|_| refused())?;
    Ok(())
}

impl ProviderFleet {
    pub(crate) fn prepare(
        inputs: &mut CapturedAppGroupInputs,
    ) -> io::Result<Option<(Self, PreparedCryptoInputs)>> {
        let Some(state) = inputs.fleet_state().cloned() else {
            if inputs.fleet_of_other_identity() {
                crate::apple::log_code("own_fleet", "list_of_other_identity_ignored");
            }
            return Ok(None);
        };
        let now = aegis_core::secure_channel::registry::unix_now().map_err(|_| refused())?;
        let public = inputs.captured_public_payload()?;
        let held = held_roots(&state, &public, now)?;
        let mut candidates = Vec::new();
        let mut pins = Vec::new();
        let prepared = held
            .prepare(now, |server| {
                let mut policy = BoundRelayPolicy::capture(inputs)?;
                project(&mut policy, server)?;
                let crypto =
                    PreparedCryptoInputs::from_snapshot(policy, inputs.captured_crypto_payload()?)?;
                pins.extend(crypto.carrier_pins());
                candidates.push(Some(crypto));
                Ok(candidates.len() - 1)
            })
            .map_err(|_| refused())?;
        pins.sort();
        pins.dedup();
        if pins.len() > crate::leak_guard::MAX_RELAY_PINS {
            return Err(refused());
        }
        let first = candidates
            .first_mut()
            .and_then(Option::take)
            .ok_or_else(refused)?;
        Ok(Some((
            Self {
                prepared,
                candidates,
                pins,
            },
            first,
        )))
    }
}
