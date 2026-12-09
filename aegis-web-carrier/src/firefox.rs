//! Firefox's explicit laboratory H2 connection path.
use aegis_browser_profile::H2Plan;

pub fn firefox_profile_h2_builder(plan: &H2Plan) -> std::io::Result<h2::client::Builder> {
    aegis_family_firefox::apply::h2_builder(plan)
        .map_err(|reason| std::io::Error::new(std::io::ErrorKind::InvalidInput, reason))
}

/// Use this only after the outer TLS stream has authenticated its peer and
/// selected h2. The supplied plan controls the actual h2 connection writer.
pub async fn firefox_h2_handshake<IO>(
    io: IO,
    plan: &H2Plan,
) -> std::io::Result<(
    h2::client::SendRequest<bytes::Bytes>,
    h2::client::Connection<IO, bytes::Bytes>,
)>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    firefox_profile_h2_builder(plan)?
        .handshake(io)
        .await
        .map_err(std::io::Error::other)
}

#[cfg(test)]
#[path = "firefox_tests.rs"]
mod tests;
