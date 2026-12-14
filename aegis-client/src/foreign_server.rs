//! A server that failed its identity check before device authentication: a
//! foreign server answers at this address. The fleet cycle skips it and goes
//! on; only when every address answers so does the cycle end with its own
//! error. TLS 1.3 guarantees the device sent nothing but the outer hello: its
//! certificate and data follow only a verified server.

/// The pinned ECH configuration was not accepted at this address.
#[derive(Debug, thiserror::Error)]
#[error("required ECH was not accepted by the relay (status={0})")]
pub struct EchNotAccepted(pub String);

/// Every address of the fleet cycle answered with a foreign server: most
/// likely the device's own network intercepts. There is no fallback.
#[derive(Debug, thiserror::Error)]
#[error("foreign servers answer at every fleet address")]
pub struct ForeignServersEverywhere {
    pub servers: Vec<String>,
}

impl ForeignServersEverywhere {
    pub const CODE: &'static str = "foreign_servers_everywhere";
}

/// The server at this address failed its identity check (outer or inner
/// certificate against the pinned CA over TCP or QUIC, or ECH). Only meaningful before inner
/// device authentication; the caller checks that.
pub fn is_foreign_server(error: &anyhow::Error) -> bool {
    error.chain().any(foreign_source)
}

fn foreign_source(source: &(dyn std::error::Error + 'static)) -> bool {
    if source.is::<EchNotAccepted>() {
        return true;
    }
    if let Some(inner) = source
        .downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::get_ref)
    {
        if foreign_source(inner) {
            return true;
        }
    }
    if let Some(quinn::ConnectionError::TransportError(local)) =
        source.downcast_ref::<quinn::ConnectionError>()
    {
        // This client closed the QUIC handshake with a certificate alert: the
        // server's certificate failed our pinned roots (rustls or the
        // Chrome-like stack, which both map a failed check to these alerts).
        return CERTIFICATE_ALERTS
            .iter()
            .any(|alert| local.code == quinn::TransportErrorCode::crypto(*alert));
    }
    matches!(
        source.downcast_ref::<rustls::Error>(),
        Some(rustls::Error::InvalidCertificate(_))
    )
}

/// bad_certificate, certificate_expired, certificate_unknown, unknown_ca and
/// decrypt_error (a chain whose signature fails against our roots). Not
/// unsupported_certificate (an Ed25519 relay key: our own setup) and not
/// certificate_revoked (sent by a server, never by this client).
const CERTIFICATE_ALERTS: [u8; 5] = [42, 45, 46, 48, 51];

#[cfg(test)]
#[path = "foreign_server_tests.rs"]
mod tests;
