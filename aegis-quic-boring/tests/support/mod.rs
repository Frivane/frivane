//! First-flight input shared by the QUIC ClientHello tests.

use quinn_proto::transport_parameters::TransportParameters;

/// The client transport-parameter block an enrolled Quinn endpoint hands to
/// `ChromeQuicClientConfig::start_session` for the stable Chrome 157 profile.
///
/// It is built from the product's own inputs, not from a Chrome capture: the
/// profile's flow-control limits and source CID length, and Quinn's default
/// `max_udp_payload_size`. The Chrome rewrite keeps the stable profile's
/// values as Quinn wrote them, so a test can compare its output with wire
/// bytes from Chrome. The block also carries what a default Quinn endpoint
/// writes and Chrome 157 does not send: `active_connection_id_limit` 5,
/// `grease_quic_bit`, draft `min_ack_delay`, and the old 65535 datagram
/// clamp. The rewrite must remove or replace them. Quinn's random grease
/// parameter cannot be expressed here, because `TransportParameters::read`
/// drops reserved ids.
///
/// RFC 9000 section 7.3 requires a client to send
/// `initial_source_connection_id`. A block without it is not a client block,
/// and the rewrite refuses it before any ClientHello exists.
pub fn enrolled_client_parameters() -> TransportParameters {
    let transport = &aegis_chrome_profile::chrome_stable().quic.transport;
    let measured = |value: Option<u64>| value.expect("stable profile lacks a QUIC limit");
    let stream_data = measured(transport.initial_max_stream_data);
    let source_cid_len = transport
        .source_connection_id_length
        .expect("stable profile lacks source_connection_id_length");
    let udp_payload = quinn_proto::EndpointConfig::default().get_max_udp_payload_size();
    let mut block = Vec::new();
    for (id, value) in [
        (0x01, measured(transport.max_idle_timeout_ms)),
        (0x03, udp_payload),
        (0x04, measured(transport.initial_max_data)),
        (0x05, stream_data),
        (0x06, stream_data),
        (0x07, stream_data),
        (0x08, measured(transport.initial_max_streams_bidi)),
        (0x09, measured(transport.initial_max_streams_uni)),
        (0x0e, 5),
        (0x20, 65_535),
        (0xff04_de1b, 1_000),
    ] {
        put(&mut block, id, &varint(value));
    }
    put(&mut block, 0x0f, &vec![0x5a; usize::from(source_cid_len)]);
    put(&mut block, 0x2ab2, &[]);
    TransportParameters::read(quinn_proto::Side::Server, &mut block.as_slice())
        .expect("decode the enrolled client transport parameters")
}

fn put(out: &mut Vec<u8>, id: u64, value: &[u8]) {
    out.extend_from_slice(&varint(id));
    out.extend_from_slice(&varint(value.len() as u64));
    out.extend_from_slice(value);
}

fn varint(value: u64) -> Vec<u8> {
    if value < 1 << 6 {
        vec![value as u8]
    } else if value < 1 << 14 {
        ((value as u16) | 0x4000).to_be_bytes().to_vec()
    } else if value < 1 << 30 {
        ((value as u32) | 0x8000_0000).to_be_bytes().to_vec()
    } else {
        (value | 0xc000_0000_0000_0000).to_be_bytes().to_vec()
    }
}
