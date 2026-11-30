//! Explicit admitted numeric-pool learning, no probing or authentication replay.
//!
//! The bounded estimator lives in [`aegis_client::endpoint_learner`]. This
//! module is the CLI owner: it still reads the CLI certificate paths once to
//! build the public identity, then ranks and tickets through the shared learner.
use super::EffectiveRelayEndpoint;
use aegis_client::endpoint_learner::{EndpointLearner, SelectionError};
use aegis_client::relay_endpoint_policy::EndpointId;
use aegis_core::RelaySettings;
use anyhow::{ensure, Context};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;

#[cfg(test)]
pub(super) use aegis_client::endpoint_learner::{ContextState, Registry};

pub(super) struct Selection {
    learner: EndpointLearner,
    pool: Vec<EffectiveRelayEndpoint>,
    settings: Arc<RelaySettings>,
}

#[derive(Clone)]
pub(super) struct Attempt {
    ticket: aegis_client::endpoint_learner::AttemptTicket,
    settings: Arc<RelaySettings>,
}

fn profile_identity(settings: &RelaySettings) -> anyhow::Result<[u8; 32]> {
    let bytes = serde_json::to_vec(settings)?;
    ensure!(
        bytes.len() <= 65536,
        "endpoint bandit profile exceeds bounded identity envelope"
    );
    let mut hash = Sha256::new();
    hash.update(b"aegis.endpoint-paper-bandit.profile.v1\0");
    hash.update(bytes);
    let inner = settings
        .inner_tls
        .as_ref()
        .context("endpoint bandit requires device TLS")?;
    for path in [
        settings
            .ca_cert
            .as_deref()
            .context("endpoint bandit requires outer CA")?,
        inner.server_ca.as_path(),
        inner.cert.as_path(),
    ] {
        hash.update(
            aegis_core::secure_channel::public_certificate_chain_sha256(path)
                .context("endpoint bandit public certificate identity rejected")?,
        );
    }
    Ok(hash.finalize().into())
}

pub(super) fn prepare(
    settings: &RelaySettings,
    host: &str,
    port: u16,
    transport: &'static str,
) -> anyhow::Result<Option<Selection>> {
    prepare_at(settings, host, port, transport, None)
}

pub(super) fn prepare_at(
    settings: &RelaySettings,
    host: &str,
    port: u16,
    transport: &'static str,
    origin: Option<tokio::time::Instant>,
) -> anyhow::Result<Option<Selection>> {
    let Some(config) = &settings.endpoint_bandit else {
        return Ok(None);
    };
    // Mandatory snapshot before certificate identity and before the learner
    // builds the graph. No snapshot policy returns immediately.
    let verified_snapshot = config
        .admit_topology_snapshot(&settings.endpoints, std::time::SystemTime::now())
        .map_err(|error| anyhow::anyhow!("topology snapshot refused: {error}"))?;
    let deadline = origin
        .unwrap_or_else(tokio::time::Instant::now)
        .checked_add(Duration::from_millis(settings.connect_timeout_ms))
        .context("endpoint establishment clock overflow")?;
    settings
        .validate_inner_tls_transport()
        .map_err(anyhow::Error::msg)?;
    ensure!(
        !host.is_empty()
            && host.len() <= 253
            && port > 0
            && !host.chars().any(|c| c.is_whitespace() || c.is_control()),
        "endpoint bandit target context exceeds bounds"
    );
    ensure!(
        tokio::time::Instant::now() < deadline,
        "endpoint admission exceeded establishment deadline before public identity"
    );
    let identity = profile_identity(settings)?;
    ensure!(
        tokio::time::Instant::now() < deadline,
        "endpoint public identity exceeded establishment deadline"
    );
    let mut hash = Sha256::new();
    hash.update(b"aegis.endpoint-paper-bandit.context.v1\0");
    hash.update(transport.as_bytes());
    hash.update([0]);
    hash.update(host.as_bytes());
    hash.update(port.to_be_bytes());
    let context: [u8; 32] = hash.finalize().into();
    let pool = super::effective_relay_endpoints(settings);
    let ids: Vec<EndpointId> = pool.iter().map(|endpoint| endpoint.id).collect();
    let mut learner = EndpointLearner::admit(
        identity,
        context,
        config,
        &ids,
        settings.endpoints.len(),
        deadline,
    )?;
    if let Some(snapshot) = &verified_snapshot {
        learner.bind_verified_graph(snapshot)?;
    }
    Ok(Some(Selection {
        learner,
        pool,
        settings: Arc::new(settings.clone()),
    }))
}

impl Selection {
    #[cfg(test)]
    pub(super) fn state(&self) -> &std::sync::Arc<std::sync::Mutex<ContextState>> {
        self.learner.state()
    }

    #[cfg(test)]
    pub(super) fn set_deadline(&mut self, deadline: tokio::time::Instant) {
        self.learner.set_deadline(deadline);
    }

    fn arm(&self, server: &str) -> anyhow::Result<EndpointId> {
        self.pool
            .iter()
            .find(|endpoint| endpoint.server == server)
            .map(|endpoint| endpoint.id)
            .context("endpoint was not admitted by pinned pool")
    }

    pub(super) fn rank(
        &self,
        eligible: Vec<EffectiveRelayEndpoint>,
    ) -> anyhow::Result<Vec<EffectiveRelayEndpoint>> {
        let mut ids = Vec::with_capacity(eligible.len());
        for endpoint in &eligible {
            ensure!(
                self.pool.contains(endpoint),
                "endpoint rank received an unadmitted identity"
            );
            ensure!(
                !ids.contains(&endpoint.id),
                "duplicate endpoint eligibility"
            );
            ids.push(endpoint.id);
        }
        let ranked = self.learner.rank(&ids, std::time::Instant::now())?;
        Ok(ranked
            .into_iter()
            .map(|id| {
                self.pool
                    .iter()
                    .find(|endpoint| endpoint.id == id)
                    .expect("ranked id is in the admitted pool")
                    .clone()
            })
            .collect())
    }

    pub(super) fn attempt(&self, server: &str) -> anyhow::Result<Option<Attempt>> {
        let id = self.arm(server)?;
        match self.learner.begin_attempt(id, self.learner.deadline()) {
            Ok(ticket) => Ok(Some(Attempt {
                ticket,
                settings: self.settings.clone(),
            })),
            Err(SelectionError::Ineligible) => Ok(None),
            Err(error) => Err(anyhow::Error::new(error)),
        }
    }
}

impl Attempt {
    pub(super) fn establishment_boundary(
        &self,
        boundary: aegis_core::routing_export::EstablishmentBoundary,
    ) -> anyhow::Result<()> {
        Ok(self.ticket.establishment_boundary(boundary)?)
    }

    pub(super) fn observe_io<'a, F: std::future::Future + 'a>(
        &'a self,
        future: F,
    ) -> impl std::future::Future<Output = F::Output> + 'a {
        aegis_client::routing_export::within_attempt(&self.ticket, future)
    }

    #[cfg(test)]
    pub(super) fn set_deadline(&mut self, deadline: tokio::time::Instant) {
        self.ticket.set_deadline(deadline);
    }

    pub(super) fn deadline(&self) -> tokio::time::Instant {
        self.ticket.deadline()
    }

    pub(super) fn validate_after_open(&self) -> anyhow::Result<()> {
        ensure!(
            tokio::time::Instant::now() < self.ticket.deadline(),
            "endpoint establishment deadline exceeded"
        );
        ensure!(
            profile_identity(&self.settings)? == self.ticket.identity(),
            "endpoint trust identity changed during establishment"
        );
        ensure!(
            tokio::time::Instant::now() < self.ticket.deadline(),
            "endpoint identity observation exceeded establishment deadline"
        );
        Ok(())
    }

    pub(super) fn terminal_failure(&self) {
        self.ticket.terminal_failure();
    }

    pub(super) fn accepted_sent(&self) {
        self.ticket.accepted_sent();
    }

    pub(super) fn observed_response(&self) {
        self.ticket.observed_response();
    }

    #[cfg(test)]
    pub(super) fn progress(&self) {
        self.ticket.progress();
    }

    pub(super) fn pre_auth_failure(&self) {
        self.ticket.pre_auth_failure();
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod export_custody_tests;
