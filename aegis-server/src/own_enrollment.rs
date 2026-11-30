//! Own-server same-tuple gateway: no CDN credential and no issuer key.
use crate::config::ServerConfig;
use crate::session::fronted::forward::Forwarder;
use aegis_core::fronted_origin::EnrollmentForwardSettings;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub path: String,
    pub authority: String,
    pub upstream: EnrollmentForwardSettings,
}

pub(crate) fn validate(config: &ServerConfig) -> anyhow::Result<()> {
    let Some(settings) = &config.transport.own_enrollment else {
        return Ok(());
    };
    aegis_core::enrollment_route::carrier_path(Some(&settings.path))?;
    let address = settings.upstream.authority_address;
    let listen: std::net::SocketAddr = config.listen.parse()?;
    anyhow::ensure!(
        address.ip().is_loopback()
            && address.port() >= 1024
            && address.port() != listen.port()
            && (1..=32).contains(&settings.upstream.max_concurrent),
        "own enrollment requires a bounded private loopback authority"
    );
    let identity: std::net::Ipv4Addr = settings.authority.parse()?;
    anyhow::ensure!(
        !identity.is_unspecified()
            && !identity.is_multicast()
            && settings.upstream.server_name == settings.authority
            && settings.upstream.ca.is_absolute(),
        "own enrollment requires the pinned IP identity and absolute CA path"
    );
    anyhow::ensure!(
        config.transport.inner_tls.is_some()
            && config.transport.disable_legacy_paths
            && config.transport.https_bridge.is_none()
            && config.transport.fronted_origin.is_none()
            && config.auth_token.is_empty()
            && config.legacy_auth_tokens.is_empty()
            && config.fallback == "close"
            && !config.bundle_endpoint.enabled
            && config.transport.secure_grpc_path.as_deref() != Some(settings.path.as_str()),
        "own enrollment requires exclusive enrolled transport and distinct mounts"
    );
    Ok(())
}

pub(crate) struct Gateway {
    pub path: String,
    authority: String,
    pub forward: Forwarder,
}

impl Gateway {
    pub fn load(settings: &Settings) -> anyhow::Result<Self> {
        Ok(Self {
            path: settings.path.clone(),
            authority: settings.authority.clone(),
            forward: Forwarder::load(&settings.upstream)?,
        })
    }

    pub fn admits<T>(&self, request: &http::Request<T>) -> bool {
        admits(&self.path, &self.authority, request)
    }
}

fn admits<T>(path: &str, authority: &str, request: &http::Request<T>) -> bool {
    let mut types = request.headers().get_all(http::header::CONTENT_TYPE).iter();
    request.method() == http::Method::POST
        && request.version() == http::Version::HTTP_2
        && request.uri().scheme_str() == Some("https")
        && request
            .uri()
            .path_and_query()
            .is_some_and(|p| p.as_str() == path)
        && request
            .uri()
            .authority()
            .is_some_and(|a| a.as_str() == authority)
        && request
            .headers()
            .get_all(http::header::HOST)
            .iter()
            .all(|h| h.as_bytes() == authority.as_bytes())
        && types.next().is_some_and(|v| v == "application/grpc")
        && types.next().is_none()
        && request.extensions().get::<h2::ext::Protocol>().is_none()
}

#[cfg(test)]
#[path = "own_enrollment_tests.rs"]
mod tests;
