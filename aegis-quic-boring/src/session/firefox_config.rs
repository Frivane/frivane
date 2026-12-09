//! Explicit Firefox QUIC configuration. No Chrome profile can select it.
use crate::{verify::PeerVerifier, Error};
use aegis_family_firefox::{apply::AppliedTls, apply_quic::AppliedQuic};
use quinn_proto::{
    crypto::{ClientConfig, Session},
    transport_parameters::TransportParameters,
    ConnectError,
};
use std::sync::Arc;

pub struct FirefoxQuicClientConfig {
    pub(super) tls: AppliedTls,
    pub(super) quic: AppliedQuic,
    pub(super) verifier: Arc<dyn PeerVerifier>,
}

impl FirefoxQuicClientConfig {
    pub fn new(
        tls: AppliedTls,
        quic: AppliedQuic,
        verifier: Arc<dyn PeerVerifier>,
    ) -> Result<Self, Error> {
        if tls.plan().transport != aegis_browser_profile::Transport::Quic
            || tls.plan().hello != quic.plan().hello
        {
            return Err(Error::Ssl("Firefox QUIC and TLS plans disagree"));
        }
        Ok(Self {
            tls,
            quic,
            verifier,
        })
    }
}
impl ClientConfig for FirefoxQuicClientConfig {
    fn firefox_initial_flight(&self) -> bool {
        true
    }
    fn start_session(
        self: Arc<Self>,
        version: u32,
        name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn Session>, ConnectError> {
        if version != 1 {
            return Err(ConnectError::UnsupportedVersion);
        }
        super::tls_session::BoringSession::new_firefox(&self, name, params)
            .map(|session| Box::new(session) as Box<dyn Session>)
            .map_err(|error| {
                ConnectError::InvalidServerName(format!("Firefox QUIC plan refused: {error}"))
            })
    }
}
