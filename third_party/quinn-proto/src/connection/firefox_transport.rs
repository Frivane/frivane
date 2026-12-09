//! Configure the local state before the first packet is processed.
use super::Connection;

pub(super) fn configure(connection: &mut Connection) {
    if connection.side.is_client() {
        if let Some((ack, windows)) = connection.config.firefox_receive_limits {
            connection.ack_frequency.max_ack_delay =
                std::time::Duration::from_millis(ack.into_inner());
            connection.streams.set_firefox_receive_windows(windows);
        }
    }
}

#[cfg(test)]
#[path = "firefox_transport_tests.rs"]
mod tests;
