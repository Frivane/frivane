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

/// The enrolled QUIC outer TLS is the device identity. Once connected, this
/// client takes a close only under the Handshake or 1-RTT keys, which nobody
/// on the path has: our quinn-proto reads no frame of an Initial packet then,
/// because its keys follow from a connection ID in the clear.
///
/// Only a TLS alert about the client certificate names the device. The relay
/// also closes before its 200 when the address is banned, when the first
/// request is late and when it shuts down, and it says nothing more to a
/// device it does not know. Such a close ends this session without another
/// carrier, but it is no verdict: the owner keeps the network closed and asks
/// again. A connection lost or reset in that window stays a carrier outage
/// that may try the next carrier.
pub(super) fn enrolled_quic_unavailable(
    conn: &quinn::Connection,
    error: anyhow::Error,
) -> anyhow::Error {
    match conn.close_reason() {
        Some(quinn::ConnectionError::ConnectionClosed(close)) => {
            match authenticated_close_code(u64::from(close.error_code)) {
                Some(refusal) => anyhow::Error::new(refusal).context(error),
                None => error.context(CLOSED_WITHOUT_A_REASON),
            }
        }
        Some(quinn::ConnectionError::ApplicationClosed(_)) => {
            error.context(CLOSED_WITHOUT_A_REASON)
        }
        Some(reason) if aegis_client::enrolled_quic_failure::tls_refused_here(&reason) => {
            error.context("enrolled QUIC TLS refused")
        }
        _ => CarrierUnavailable::new(error).into(),
    }
}

const CLOSED_WITHOUT_A_REASON: &str =
    "the relay closed enrolled QUIC before its answer and named no reason";

// Only after Quinn returned an authenticated connection. The same alert
// codes in an Initial close prove nothing, and a connected client ignores it.
fn authenticated_close_code(code: u64) -> Option<DeviceRefusal> {
    // CRYPTO_ERROR is 0x100 plus the TLS alert.
    let alert = u8::try_from(code.checked_sub(0x100)?).ok()?;
    aegis_client::device_certificate_status::alert_refusal(alert.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_certificate_alert_names_the_device() {
        for (alert, refusal) in [
            (44, DeviceRefusal::Revoked),
            (45, DeviceRefusal::Expired),
            (42, DeviceRefusal::Rejected),
            (43, DeviceRefusal::Rejected),
            (46, DeviceRefusal::Rejected),
            (48, DeviceRefusal::Rejected),
            (49, DeviceRefusal::Rejected),
            (116, DeviceRefusal::Rejected),
        ] {
            assert_eq!(authenticated_close_code(0x100 + alert), Some(refusal));
            // The bare number is a transport code, not an alert.
            assert_eq!(authenticated_close_code(alert), None);
        }
        // No error, internal error, refused, handshake_failure, decrypt_error,
        // internal_error, the H3 codes next to the range and the last code.
        for code in [0, 1, 2, 0x128, 0x133, 0x150, 0x200, 0x22c, u64::MAX] {
            assert_eq!(authenticated_close_code(code), None, "{code:#x}");
        }
    }
}
