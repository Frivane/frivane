use super::OuterHandshakeInterrupted;

/// A cut connection, or an alert that anyone on the path can write, may try
/// the next carrier. A server certificate this client refused stays a stop.
pub(super) fn outer_handshake_failure(error: std::io::Error) -> anyhow::Error {
    use std::io::ErrorKind;
    if aegis_core::unproven_alert::is_unproven_alert(&error)
        || matches!(
            error.kind(),
            ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::UnexpectedEof
                | ErrorKind::BrokenPipe
                | ErrorKind::NotConnected
        )
    {
        OuterHandshakeInterrupted::new(error).into()
    } else {
        error.into()
    }
}
