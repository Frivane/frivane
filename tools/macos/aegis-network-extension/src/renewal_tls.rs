//! Inner enrollment TLS shared by renewal and first host enrollment.
use super::{enrollment_provider, AttemptError, FailureClass, AUTHORITY_REFUSED, ENROLLMENT_ALPN};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{
    rustls::{self, pki_types::ServerName},
    TlsConnector,
};

const HANDSHAKE_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

pub(super) struct Client {
    config: Arc<rustls::ClientConfig>,
    floor: aegis_core::secure_channel::kx_floor::KxFloorGate,
    name: ServerName<'static>,
}

impl Client {
    pub(super) fn new(
        inner_ca: &[u8],
        floor_ca: &[u8],
        name: ServerName<'static>,
    ) -> Result<Self, &'static str> {
        let roots = aegis_core::secure_channel::trust_roots_from_pem(inner_ca)
            .map_err(|_| AUTHORITY_REFUSED)?;
        let mut inner = rustls::ClientConfig::builder_with_provider(enrollment_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| AUTHORITY_REFUSED)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        inner.alpn_protocols = vec![ENROLLMENT_ALPN.to_vec()];
        inner.resumption = rustls::client::Resumption::disabled();
        inner.enable_early_data = false;
        inner.key_log = Arc::new(rustls::NoKeyLog);
        Ok(Self {
            config: Arc::new(inner),
            name,
            floor: aegis_core::secure_channel::kx_floor::KxFloorGate::pinned(floor_ca),
        })
    }

    pub(super) fn with_floor_path(mut self, path: std::path::PathBuf) -> Self {
        self.floor = self.floor.with_path(path);
        self
    }

    #[cfg(test)]
    pub(super) fn config(&self) -> &rustls::ClientConfig {
        &self.config
    }

    pub(super) async fn connect<S>(
        &self,
        io: S,
    ) -> Result<tokio_rustls::client::TlsStream<S>, AttemptError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let connector = TlsConnector::from(self.config.clone());
        let tls =
            match tokio::time::timeout(HANDSHAKE_BUDGET, connector.connect(self.name.clone(), io))
                .await
            {
                Ok(Ok(tls)) => tls,
                Ok(Err(_)) => return Err(AttemptError::Transport(FailureClass::Unavailable)),
                Err(_) => return Err(AttemptError::Transport(FailureClass::Timeout)),
            };
        if tls.get_ref().1.alpn_protocol() != Some(ENROLLMENT_ALPN) {
            return Err(AttemptError::Transport(FailureClass::Unavailable));
        }
        self.floor
            .check(tls.get_ref().1)
            .map_err(|_| AttemptError::Transport(FailureClass::Rejected))?;
        Ok(tls)
    }
}

pub(super) fn configured(
    inner_ca: &[u8],
    floor_ca: &[u8],
    name: ServerName<'static>,
    explicit: Option<std::path::PathBuf>,
    settings: &aegis_core::Settings,
) -> Result<Client, &'static str> {
    let mut client = Client::new(inner_ca, floor_ca, name)?;
    if let Some(path) = explicit {
        client = client.with_floor_path(path);
    } else {
        client.floor = aegis_core::secure_channel::kx_floor::KxFloorGate::configured(
            floor_ca,
            settings
                .relay
                .inner_tls
                .as_ref()
                .and_then(|tls| tls.kx_floor.as_ref()),
        )
        .map_err(|_| AUTHORITY_REFUSED)?;
    }
    Ok(client)
}

impl super::EnrollmentAuthority {
    /// Existing callers stay on migration step 1 until their owner sets a path.
    pub(crate) fn from_held(
        public: [Vec<u8>; 4],
        bridge: Option<crate::app_group::CapturedBridgeSnapshot>,
        bundle: &std::path::Path,
        identity: &std::path::Path,
    ) -> Result<Self, &'static str> {
        Self::from_held_with_floor(public, bridge, bundle, identity, None)
    }
}

#[cfg(test)]
#[path = "renewal_tls_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "renewal_floor_tests.rs"]
mod floor_tests;
