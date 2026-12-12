//! A TLS alert that says nothing about this device.
//!
//! Until the handshake ends, an alert is seven clear bytes that anyone on the
//! path can write. A server judges the client certificate after that: in
//! TLS 1.3 its refusal reaches the client under the session keys, on the first
//! read. So an alert inside a handshake is a cut connection, never the
//! server's verdict on the device, and it must not look like one to a caller
//! that searches an error for `rustls::Error::AlertReceived`.

use rustls::AlertDescription;
use std::io;

/// Keeps the alert for the log only.
#[derive(Debug, thiserror::Error)]
#[error("received fatal alert before the server was verified: {0:?}")]
pub struct UnprovenAlert(AlertDescription);

/// A failed client handshake, with a peer alert retyped as [`UnprovenAlert`].
/// The `io::ErrorKind` and every other error stay as they are.
pub fn handshake_failed(error: io::Error) -> io::Error {
    let alert = match error
        .get_ref()
        .and_then(|source| source.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::AlertReceived(alert)) => *alert,
        _ => return error,
    };
    io::Error::new(error.kind(), UnprovenAlert(alert))
}

/// Whether a handshake ended on a peer alert.
pub fn is_unproven_alert(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|source| source.is::<UnprovenAlert>())
}
