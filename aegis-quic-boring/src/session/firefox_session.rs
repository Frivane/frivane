//! The Firefox branch supplies a prepared session to the existing driver.
use super::*;
use crate::session::firefox_config::FirefoxQuicClientConfig;
use aegis_family_firefox::bindings::PreparedContext;

impl BoringSession {
    pub(crate) fn new_firefox(
        config: &FirefoxQuicClientConfig,
        name: &str,
        params: &TransportParameters,
    ) -> Result<Self, crate::Error> {
        let quic = &config.quic;
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        let encoded = quic.parameters(&encoded).map_err(crate::Error::Ssl)?;
        let alpn = config
            .tls
            .plan()
            .hello
            .alpn
            .iter()
            .map(|name| name.as_bytes().to_vec())
            .collect::<Vec<_>>();
        let mut ctx = PreparedContext::new(config.tls.clone(), &alpn).map_err(crate::Error::Ssl)?;
        ctx.enable_quic(
            &crate::ffi::quic_method::QUIC_METHOD,
            crate::ffi::verify::verify_peer,
        )
        .map_err(crate::Error::Ssl)?;
        let sni = name.parse::<std::net::IpAddr>().is_err();
        let prepared = ctx.new_session(sni).map_err(crate::Error::Ssl)?;
        let mut state = SessionState::new();
        state.peer_verifier = Some((config.verifier.clone(), name.to_owned()));
        let mut ssl = Ssl::from_firefox(prepared, state)?;
        ssl.set_server_name(name, sni)?;
        ssl.set_transport_params(&encoded)?;
        Ok(Self {
            ssl: Mutex::new(ssl),
            // `start_session` admits only QUIC v1 for the Firefox plan.
            version: crate::crypto::version::Version::V1,
            server_name: Some(name.to_owned()),
            side: Side::Client,
            handshake_data_reported: false,
            ech_required: false,
            hello_reported: false,
            finished_reported: false,
            firefox: true,
        })
    }
}
