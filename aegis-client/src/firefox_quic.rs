//! The catalog-selected Firefox laboratory client's authenticated QUIC path.
use super::*;
use aegis_family_firefox::apply_quic::AppliedQuic;
use aegis_quic_boring::{session::firefox_config::FirefoxQuicClientConfig, verify::PeerVerifier};
use std::sync::Arc;

struct ExplicitRoots(Arc<rustls::client::WebPkiServerVerifier>);
impl PeerVerifier for ExplicitRoots {
    fn verify(&self, chain: &[&[u8]], name: &str) -> Result<(), u8> {
        use rustls::client::danger::ServerCertVerifier;
        let name = rustls::pki_types::ServerName::try_from(name.to_owned()).map_err(|_| 42u8)?;
        let (leaf, intermediates) = chain.split_first().ok_or(42u8)?;
        let intermediates = intermediates
            .iter()
            .map(|der| rustls::pki_types::CertificateDer::from(der.to_vec()))
            .collect::<Vec<_>>();
        self.0
            .verify_server_cert(
                &rustls::pki_types::CertificateDer::from(leaf.to_vec()),
                &intermediates,
                &name,
                &[],
                rustls::pki_types::UnixTime::now(),
            )
            .map_err(|_| 42u8)?;
        Ok(())
    }
}

impl FirefoxLabClient {
    /// Endpoint and transport settings stay coupled to the exact admitted ID.
    /// A caller overriding the transport gets an explicit start_session error.
    pub fn quic_configs(&self) -> anyhow::Result<(quinn::EndpointConfig, quinn::ClientConfig)> {
        let profile = self.selected.profile();
        let tls = AppliedTls::new(FirefoxRules::tls_plan(profile, Transport::Quic))
            .map_err(anyhow::Error::msg)?;
        let quic =
            AppliedQuic::new(FirefoxRules::quic_plan(profile)).map_err(anyhow::Error::msg)?;
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(self.roots.clone()),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .map_err(|_| anyhow::anyhow!("Firefox QUIC explicit roots refused"))?;
        let transport = quic.transport_config().map_err(anyhow::Error::msg)?;
        let endpoint = quic.endpoint_config();
        let crypto = FirefoxQuicClientConfig::new(tls, quic, Arc::new(ExplicitRoots(verifier)))?;
        let mut client = quinn::ClientConfig::new(Arc::new(crypto));
        client.transport_config(Arc::new(transport));
        Ok((endpoint, client))
    }

    pub fn quic_endpoint(&self, bind: std::net::SocketAddr) -> anyhow::Result<quinn::Endpoint> {
        anyhow::ensure!(
            bind.is_ipv4(),
            "Firefox QUIC Initial has only an IPv4 capture"
        );
        let (config, client) = self.quic_configs()?;
        let socket = std::net::UdpSocket::bind(bind)?;
        socket.set_nonblocking(true)?;
        let mut endpoint =
            quinn::Endpoint::new(config, None, socket, Arc::new(quinn::TokioRuntime))?;
        endpoint.set_default_client_config(client);
        Ok(endpoint)
    }
}
