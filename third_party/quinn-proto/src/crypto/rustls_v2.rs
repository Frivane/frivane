//! A v2 connection starts with a full handshake. No v1 tickets or 0-RTT cross
//! this boundary, even when the caller supplied a shared rustls config.
use std::sync::Arc;

pub(super) fn client(
    config: &Arc<rustls::ClientConfig>,
    version: rustls::quic::Version,
) -> Arc<rustls::ClientConfig> {
    if !matches!(version, rustls::quic::Version::V2) {
        return config.clone();
    }
    let mut config = (**config).clone();
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Arc::new(config)
}

pub(super) fn server(
    config: &Arc<rustls::ServerConfig>,
    version: rustls::quic::Version,
) -> Arc<rustls::ServerConfig> {
    if !matches!(version, rustls::quic::Version::V2) {
        return config.clone();
    }
    let mut config = (**config).clone();
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.ticketer = Arc::new(NoTickets);
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Arc::new(config)
}

#[derive(Debug)]
struct NoTickets;
impl rustls::server::ProducesTickets for NoTickets {
    fn enabled(&self) -> bool {
        false
    }
    fn lifetime(&self) -> u32 {
        0
    }
    fn encrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn decrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
}
