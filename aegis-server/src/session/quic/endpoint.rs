use std::sync::Arc;

/// The relay's QUIC endpoint over its wrapped listening socket, as
/// `quinn::Endpoint::new` builds it from the standard UDP socket. The relay's
/// handshake flight spans several datagrams, so every handshake flight on
/// this shared socket leaves unsegmented (F20 stage 4; see
/// `aegis_core::quic_segment_gate`). Its 1-RTT batches stay segmented: on an
/// egress without checksum offload the first one is lost once, recovered
/// with the measured RTT, and quinn-udp stops segmenting for the socket.
pub(super) fn quic_server_endpoint_over(
    server_config: quinn::ServerConfig,
    quic_v2_fallback: bool,
    udp: Arc<dyn quinn::AsyncUdpSocket>,
    runtime: Arc<dyn quinn::Runtime>,
) -> std::io::Result<quinn::Endpoint> {
    quinn::Endpoint::new_with_abstract_socket(
        endpoint_config(quic_v2_fallback),
        Some(server_config),
        aegis_core::quic_segment_gate::HandshakeSegmentGate::wrap(udp),
        runtime,
    )
}

fn endpoint_config(v2: bool) -> quinn::EndpointConfig {
    let mut config = quinn::EndpointConfig::default();
    if v2 {
        let mut versions = quinn_proto::DEFAULT_SUPPORTED_VERSIONS.to_vec();
        versions.push(0x6b33_43cf);
        config.supported_versions(versions);
    }
    config
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod vn_wire_tests;
