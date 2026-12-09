//! Session-local evidence joins only signed routes to the exact same server.
use super::*;
use aegis_core::{
    brain::carrier_failover::{quic_v2::Selection, NetworkKey},
    carrier_program::CarrierChannel,
};

pub(super) struct Evidence {
    settings: RelaySettings,
    endpoints: Vec<EffectiveRelayEndpoint>,
    timed_out: Mutex<Vec<usize>>,
}
impl Evidence {
    pub(super) fn new(settings: &RelaySettings, endpoints: &[EffectiveRelayEndpoint]) -> Self {
        Self {
            settings: settings.clone(),
            endpoints: endpoints.to_vec(),
            timed_out: Mutex::new(Vec::new()),
        }
    }
}

/// The reservation survives await and is released on cancellation or route change.
pub(crate) struct VersionAttempt {
    shared: Arc<SessionShared>,
    network: NetworkKey,
    carrier: usize,
    settled: bool,
    reserved: bool,
}
impl VersionAttempt {
    pub(crate) fn finish(mut self, success: bool) {
        if self.shared.network.key() == Some(self.network) {
            if let Ok(mut controller) = self.shared.controller.lock() {
                controller.quic_v2_result(self.network, self.carrier, success, monotonic_now());
            }
            // A successful authenticated v2 probe recovers this QUIC route;
            // failure uses its own version cooldown and preserves H2.
            if success {
                self.shared
                    .record(self.carrier, monotonic_now(), CarrierOutcome::Opened);
            }
            if let Some(dir) = &self.shared.memory {
                self.shared.publish_memory(dir);
            }
            self.settled = true;
        }
    }
}
impl Drop for VersionAttempt {
    fn drop(&mut self) {
        if !self.settled && self.reserved {
            if let Ok(mut controller) = self.shared.controller.lock() {
                controller.quic_v2_cancel(self.network, self.carrier, monotonic_now());
            }
        }
    }
}

impl Ticket {
    pub(crate) fn version_attempt(&self, carrier: usize, h2: bool) -> Option<VersionAttempt> {
        let shared = &self.0.shared;
        let evidence = &shared.quic_v2;
        let endpoint = evidence.endpoints.get(carrier)?;
        if endpoint.channel != Some(CarrierChannel::MasqueQuic) {
            return None;
        }
        let settings = super::super::relay_settings_for_endpoint(&evidence.settings, endpoint);
        let allowed = settings
            .quic_v2_runtime
            .as_ref()
            .is_some_and(|permit| permit.permits(&settings));
        let network = shared.network.key()?;
        let selection = shared.controller.lock().ok()?.quic_v2_select(
            network,
            carrier,
            settings.quic_v2.enabled,
            allowed,
            settings.quic_v2.initial_timeouts,
            h2,
            monotonic_now(),
        );
        (selection != Selection::V1).then(|| VersionAttempt {
            shared: shared.clone(),
            network,
            carrier,
            settled: false,
            reserved: selection == Selection::Probe,
        })
    }

    pub(crate) fn remembered_version(&self) -> Option<VersionAttempt> {
        self.version_attempt(self.0.carrier, false)
    }

    pub(crate) fn version_one_result(&self, timeout: bool) {
        let shared = &self.0.shared;
        if !shared.quic_v2.settings.quic_v2.enabled {
            return;
        }
        let Some(network) = shared.network.key() else {
            return;
        };
        if let Ok(mut controller) = shared.controller.lock() {
            controller.quic_v1_result(network, self.0.carrier, timeout, monotonic_now());
        }
        if timeout {
            if let Ok(mut failed) = shared.quic_v2.timed_out.lock() {
                if !failed.contains(&self.0.carrier) {
                    failed.push(self.0.carrier);
                }
            }
        }
    }

    /// Called only after this session's direct H2 authentication succeeds.
    /// A different address, authority, carrier role or session cannot qualify.
    pub(crate) fn h2_probe(&self) -> Option<(RelaySettings, VersionAttempt)> {
        let evidence = &self.0.shared.quic_v2;
        let h2 = evidence.endpoints.get(self.0.carrier)?;
        if h2.channel != Some(CarrierChannel::DirectH2) {
            return None;
        }
        let failed = evidence.timed_out.lock().ok()?.clone();
        for index in failed {
            let endpoint = evidence.endpoints.get(index)?;
            if endpoint.server != h2.server || endpoint.server_name != h2.server_name {
                continue;
            }
            if let Some(attempt) = self.version_attempt(index, true) {
                return Some((
                    super::super::relay_settings_for_endpoint(&evidence.settings, endpoint),
                    attempt,
                ));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests;
