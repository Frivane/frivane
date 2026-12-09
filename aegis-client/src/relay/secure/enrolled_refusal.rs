use super::{CarrierUnavailable, DialFailure};
use aegis_client::device_certificate_status::DeviceRefusal;

/// The enrolled QUIC handshake failed. A TLS refusal raised by this client
/// stops the session like an outer TLS certificate or ECH refusal on TCP. A
/// lost, refused or timed-out handshake, and a close or a malformed message
/// before the peer is authenticated, is a dial failure that may try the next
/// carrier.
pub(super) fn enrolled_quic_connect_failure(
    error: quinn::ConnectionError,
    chrome: bool,
) -> anyhow::Error {
    #[cfg(feature = "chrome-like-quic")]
    if chrome {
        if let Some(refusal) = aegis_client::chrome_enrolled_quic::refusal(&error) {
            return anyhow::Error::new(refusal)
                .context(format!("enrolled QUIC TLS refused: {error}"));
        }
    }
    let _ = chrome;
    if aegis_client::enrolled_quic_failure::tls_refused_here(&error) {
        return anyhow::Error::new(error).context("enrolled QUIC TLS refused");
    }
    DialFailure::quic(error).into()
}

/// The enrolled QUIC outer TLS is the device identity, and its 1-RTT close
/// cannot be forged on path. When the authenticated server closes the
/// connection before its 200 (an unlisted or revoked device is closed
/// without a reason, by design) or TLS refuses after the handshake, the
/// session stops. A connection lost or reset in that window stays a carrier
/// outage that may try the next carrier.
pub(super) fn enrolled_quic_unavailable(
    conn: &quinn::Connection,
    error: anyhow::Error,
) -> anyhow::Error {
    match conn.close_reason() {
        Some(quinn::ConnectionError::ConnectionClosed(close)) => {
            anyhow::Error::new(authenticated_close_code(u64::from(close.error_code))).context(error)
        }
        Some(quinn::ConnectionError::ApplicationClosed(_)) => {
            anyhow::Error::new(DeviceRefusal::Rejected).context(error)
        }
        Some(reason) if aegis_client::enrolled_quic_failure::tls_refused_here(&reason) => {
            error.context("enrolled QUIC TLS refused")
        }
        _ => CarrierUnavailable::new(error).into(),
    }
}

// Only after Quinn returned an authenticated connection. The same alert
// codes in an Initial close cannot prove a device refusal.
fn authenticated_close_code(code: u64) -> DeviceRefusal {
    match code {
        0x12c => DeviceRefusal::Revoked, // CRYPTO_ERROR + certificate_revoked (44)
        0x12d => DeviceRefusal::Expired, // CRYPTO_ERROR + certificate_expired (45)
        _ => DeviceRefusal::Rejected,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticated_quic_alerts_keep_the_servers_explicit_reason() {
        assert_eq!(authenticated_close_code(0x12c), DeviceRefusal::Revoked);
        assert_eq!(authenticated_close_code(0x12d), DeviceRefusal::Expired);
        assert_eq!(authenticated_close_code(0), DeviceRefusal::Rejected);
    }
}
