//! What a failed enrolled QUIC handshake proves.
//!
//! Until the handshake completes the peer is not authenticated. A
//! CONNECTION_CLOSE that arrives in that window is network input: its Initial
//! keys follow from the connection ID in the clear client Initial, so anyone
//! who sees that packet can forge a close with any code, a TLS alert included.
//! It is a carrier failure and the next carrier may be tried. So is an error
//! this client raised over bytes that anyone can write in that window: a
//! forged server Initial carries a ServerHello or a frame as easily as a
//! close. A refusal of what the peer proved or failed to prove, the server
//! certificate and its signature or ECH, is a trust decision and stops the
//! session. An alert that is not known to be of the first kind stops it too.
//!
//! Shared by the Linux client and by the held client the macOS provider uses.

/// The peer (or whoever answered in its name) closed the connection before
/// the handshake completed.
pub fn closed_before_authentication(error: &quinn::ConnectionError) -> bool {
    matches!(
        error,
        quinn::ConnectionError::ConnectionClosed(_) | quinn::ConnectionError::ApplicationClosed(_)
    )
}

/// TLS alerts this client raises while it parses or negotiates handshake
/// messages, before any certificate is judged: unexpected_message,
/// record_overflow, handshake_failure, illegal_parameter, decode_error,
/// protocol_version, insufficient_security, missing_extension,
/// unsupported_extension, no_application_protocol.
const UNPROVEN_ALERTS: [u8; 10] = [10, 22, 40, 47, 50, 70, 71, 109, 110, 120];

/// The TLS alert this client raised, if any.
fn alert_raised_here(error: &quinn::ConnectionError) -> Option<u8> {
    match error {
        quinn::ConnectionError::TransportError(local) => {
            let code = u64::from(local.code);
            (0x100..0x200).contains(&code).then_some(code as u8)
        }
        _ => None,
    }
}

/// This client's TLS refused the peer: a CRYPTO_ERROR (TLS alert) code it
/// raised itself, for the server certificate, its signature or ECH.
pub fn tls_refused_here(error: &quinn::ConnectionError) -> bool {
    alert_raised_here(error).is_some_and(|alert| !UNPROVEN_ALERTS.contains(&alert))
}

/// This client gave up over bytes of an unauthenticated peer: a malformed or
/// unacceptable handshake message, or a QUIC frame that breaks the protocol.
/// Quinn reports a TLS failure that raised no alert (a local one, such as the
/// device key) as a protocol violation of its own; that is not this.
pub fn unproven_bytes_refused_here(error: &quinn::ConnectionError) -> bool {
    match error {
        quinn::ConnectionError::TransportError(local) => match alert_raised_here(error) {
            Some(alert) => UNPROVEN_ALERTS.contains(&alert),
            None => !local.reason.starts_with("TLS error"),
        },
        _ => false,
    }
}
