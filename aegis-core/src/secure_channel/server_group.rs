//! Inner TLS in group mode: devices by the owner-signed list.
//!
//! The client certificate is optional. A listed revoked key gets
//! `certificate_revoked` in the handshake; an unknown key and no certificate
//! share one concealed path (one message, then `close_notify` on a 10 ms step
//! from the handshake start). A listed `server` key gets one revision exchange.
use super::*;
use crate::group_devices::{
    conclude_saving, spki_sha256, ConcealTiming, Decision, GroupRuntime, Outcome,
};

/// Bound on delivering a handshake alert through the carrier.
const ALERT_FLUSH: Duration = Duration::from_millis(500);

/// Not an authentication failure: the connection ended on the concealed path,
/// after a slot claim, or after a neighbor exchange.
#[derive(Debug, thiserror::Error)]
pub enum GroupConnection {
    #[error("group connection concealed")]
    Concealed,
    #[error("group slot claimed")]
    Claimed,
    #[error("group neighbor exchange served")]
    PeerServed,
}

impl Server {
    /// Group mode: the registry and static pins are replaced by `runtime`.
    pub fn load_group(settings: &ServerSettings, runtime: Arc<GroupRuntime>) -> io::Result<Self> {
        let mut server =
            Self::load_with_registry_reader(settings, registry::RuntimeRegistry::load, true)?;
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid("inner TLS 1.3 unavailable"))?
            .with_client_cert_verifier(runtime.verifier())
            .with_cert_resolver(server.config.cert_resolver.clone());
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.max_early_data_size = 0;
        config.key_log = Arc::new(rustls::NoKeyLog);
        server.config = Arc::new(config);
        server.group = Some(runtime);
        Ok(server)
    }

    /// Outbound synchronization uses the same CA and rollback state as accept.
    pub fn start_group(&self) -> Option<crate::group_devices::GroupTasks> {
        self.group().map(|group| group.start(self.kx_floor.clone()))
    }

    pub fn group(&self) -> Option<&Arc<GroupRuntime>> {
        self.group.as_ref()
    }

    pub(super) async fn accept_group<S>(
        &self,
        carrier: S,
        group: &Arc<GroupRuntime>,
    ) -> io::Result<(tokio_rustls::server::TlsStream<S>, AuthorizationLease)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let started = tokio::time::Instant::now();
        let deadline = started + self.timeout;
        let timed_out = || io::Error::new(io::ErrorKind::TimedOut, AuthenticationFailure::Timeout);
        let accepted = tokio::time::timeout_at(
            deadline,
            TlsAcceptor::from(self.config.clone())
                .accept(carrier)
                .into_fallible(),
        )
        .await
        .map_err(|_| timed_out())?;
        let stream = match accepted {
            Ok(stream) => stream,
            Err((error, mut carrier)) => {
                // The alert (certificate_revoked for a listed revoked key) may
                // sit in a framing carrier's buffer: deliver it before closing.
                let _ = tokio::time::timeout(ALERT_FLUSH, async {
                    carrier.flush().await?;
                    carrier.shutdown().await
                })
                .await;
                return Err(classify_certificate_failure(error));
            }
        };
        if let Err(error) = self.kx_floor.check(stream.get_ref().1) {
            tracing::debug!(%error, "group TLS floor refused");
            tokio::time::timeout_at(deadline, group.wait_ready())
                .await
                .map_err(|_| timed_out())?;
            let wait = group.conceal_wait(self.timeout);
            crate::group_devices::discard_claim(stream, ConcealTiming { started, wait }).await;
            return Err(io::Error::other(GroupConnection::Concealed));
        }
        let leaf = stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .cloned();
        let spki = leaf.as_ref().and_then(|leaf| spki_sha256(leaf).ok());
        let peer = matches!(group.decide(spki.as_ref()), Decision::PeerServer { .. });
        if !peer {
            // Devices, strangers and empty certificates alike wait for the
            // startup exchange, so none of them is told apart by waiting.
            tokio::time::timeout_at(deadline, group.wait_ready())
                .await
                .map_err(|_| timed_out())?;
        }
        let timing = ConcealTiming {
            started,
            wait: group.conceal_wait(self.timeout),
        };
        let now = registry::unix_now()?;
        // A bound slot is confirmed to the device only once it is saved.
        match conclude_saving(stream, group.state(), timing, now, || group.changed()).await? {
            Outcome::Device { stream, device_id } => {
                let (Some(leaf), Some(spki)) = (leaf, spki) else {
                    return Err(io::Error::other(GroupConnection::Concealed));
                };
                tracing::debug!(device = %device_id, "group: device admitted");
                let fingerprint: [u8; 32] = Sha256::digest(leaf.as_ref()).into();
                Ok((stream, group.lease(fingerprint, spki)))
            }
            Outcome::PeerServer {
                mut stream,
                device_id,
            } => {
                group.serve_peer(&mut stream, &device_id).await;
                let _ = stream.shutdown().await;
                Err(io::Error::other(GroupConnection::PeerServed))
            }
            Outcome::Claimed { device_id } => {
                tracing::info!(device = %device_id, "group: slot bound");
                Err(io::Error::other(GroupConnection::Claimed))
            }
            Outcome::Concealed => Err(io::Error::other(GroupConnection::Concealed)),
        }
    }
}

/// Group mode before a distinct outer carrier response (enrolled QUIC): only a
/// device or a server of the list goes on to the inner handshake. A listed
/// revoked key normally fails TLS, but revocation can race the handshake.
pub(super) fn check_outer(group: &GroupRuntime, leaf_der: &[u8]) -> io::Result<()> {
    let spki = spki_sha256(&CertificateDer::from(leaf_der)).ok();
    match group.decide(spki.as_ref()) {
        Decision::Admit { .. } | Decision::PeerServer { .. } => Ok(()),
        Decision::Conceal => Err(io::Error::other(GroupConnection::Concealed)),
        Decision::Revoked => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            AuthenticationFailure::DeviceNotAllowed,
        )),
    }
}

impl Server {
    /// The client certificate verifier of the outer QUIC handshake in group
    /// mode: the same signed list as the inner TLS; optional certificate,
    /// `certificate_revoked` only for a listed revoked key.
    pub fn group_client_verifier(
        &self,
    ) -> Option<Arc<dyn rustls::server::danger::ClientCertVerifier>> {
        self.group
            .as_ref()
            .map(|group| group.verifier() as Arc<dyn rustls::server::danger::ClientCertVerifier>)
    }
}
