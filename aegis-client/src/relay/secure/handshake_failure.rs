use super::OuterHandshakeInterrupted;

pub(super) fn outer_handshake_failure(error: std::io::Error) -> anyhow::Error {
    use std::io::ErrorKind;
    if matches!(
        error.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::UnexpectedEof
            | ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
    ) {
        OuterHandshakeInterrupted::new(error).into()
    } else {
        error.into()
    }
}
