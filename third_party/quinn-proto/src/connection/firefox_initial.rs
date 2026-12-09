//! AEGIS-owned Firefox (neqo) fresh-client Initial laws, derived from the
//! phase-0 captures and the public neqo source (`docs/design/
//! firefox-fingerprint-spec.md` §3). No neqo code is included. Opt-in through
//! `crypto::ClientConfig::firefox_initial_flight`; default and server
//! behaviour are unchanged.
//!
//! Q1 (destination CID length) and Q2 (first Initial packet number) are
//! drawn at connection start; Q3 (one Initial per 1252-byte datagram, zeros
//! after the packet, no PADDING frame, SNI-sliced CRYPTO) is the planner in
//! `plan` driven by the writer in `flight`, hooked into
//! `Connection::populate_packet` and `poll_transmit`.
use crate::{
    ConnectionId, RandomConnectionIdGenerator, cid_generator::ConnectionIdGenerator,
    config::TransportConfig,
};
use rand::{Rng, RngExt};
use std::sync::Arc;

#[path = "firefox_initial_plan.rs"]
pub(crate) mod plan;

#[path = "firefox_initial_flight.rs"]
mod flight;
pub(super) use flight::write_frames;
pub(crate) use flight::{Flight, take_shaped, zeros_after_packet};

/// neqo pads every client Initial datagram to this size with zeros after
/// the packet (264 of 264 captured datagrams).
pub(crate) const DATAGRAM_LEN: usize = 1252;

/// The transport for a Firefox-flight client: the initial path MTU is the
/// 1252-byte datagram (neqo's IPv4 value), so the first flight's datagrams
/// are exactly one GSO segment each. Off: the same `Arc`, untouched.
pub(super) fn transport(config: Arc<TransportConfig>, enabled: bool) -> Arc<TransportConfig> {
    if !enabled {
        return config;
    }
    // `TransportConfig` is not `Clone` upstream; a field-by-field copy, as in
    // `chrome_initial::transport`, so a new upstream field fails to compile.
    let c = &*config;
    Arc::new(TransportConfig {
        #[cfg(feature = "browser-family-firefox")]
        firefox_active_connection_id_limit: c.firefox_active_connection_id_limit,
        #[cfg(feature = "browser-family-firefox")]
        firefox_receive_limits: c.firefox_receive_limits,
        max_concurrent_bidi_streams: c.max_concurrent_bidi_streams,
        max_concurrent_uni_streams: c.max_concurrent_uni_streams,
        max_idle_timeout: c.max_idle_timeout,
        stream_receive_window: c.stream_receive_window,
        receive_window: c.receive_window,
        send_window: c.send_window,
        send_fairness: c.send_fairness,
        packet_threshold: c.packet_threshold,
        time_threshold: c.time_threshold,
        initial_rtt: c.initial_rtt,
        initial_mtu: DATAGRAM_LEN as u16,
        min_mtu: c.min_mtu.min(DATAGRAM_LEN as u16),
        mtu_discovery_config: c.mtu_discovery_config.clone(),
        pad_to_mtu: c.pad_to_mtu,
        ack_frequency_config: c.ack_frequency_config.clone(),
        persistent_congestion_threshold: c.persistent_congestion_threshold,
        keep_alive_interval: c.keep_alive_interval,
        crypto_buffer_size: c.crypto_buffer_size,
        allow_spin: c.allow_spin,
        datagram_receive_buffer_size: c.datagram_receive_buffer_size,
        datagram_send_buffer_size: c.datagram_send_buffer_size,
        #[cfg(test)]
        deterministic_packet_numbers: c.deterministic_packet_numbers,
        congestion_controller_factory: c.congestion_controller_factory.clone(),
        enable_segmentation_offload: c.enable_segmentation_offload,
        qlog_sink: c.qlog_sink.clone(),
    })
}

/// neqo `cid.rs` `generate_initial`: `max(8, 5 + (v & (v >> 4)))` for one
/// random byte `v`; 8 with probability 9/16, at most 20.
pub(crate) fn dcid_len(v: u8) -> usize {
    usize::max(8, 5 + usize::from(v & (v >> 4)))
}

/// A fresh client Initial destination CID of neqo's random length.
pub(crate) fn initial_dcid() -> ConnectionId {
    let len = dcid_len(rand::rng().random());
    RandomConnectionIdGenerator::new(len).generate_cid()
}

/// neqo `crypto.rs` `randomize_first_pn`: `1 + (r0 & 31) + 32 * max(0, r1 -
/// 224)` for two random bytes; 1..=32 with probability 7/8, at most 1024.
pub(crate) fn first_packet_number_from(r0: u8, r1: u8) -> u64 {
    1 + u64::from(r0 & 0x1f) + 32 * u64::from(r1.saturating_sub(224))
}

/// The first packet number of the client Initial space.
pub(crate) fn first_packet_number<R: Rng>(rng: &mut R) -> u64 {
    first_packet_number_from(rng.random(), rng.random())
}

#[cfg(test)]
#[path = "firefox_initial_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "firefox_initial_wire_tests.rs"]
mod wire_tests;
