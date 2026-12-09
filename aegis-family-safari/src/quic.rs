//! Safari (Apple stack) QUIC rules: transport parameters that rotate as one
//! cycle with a fixed private tail, the Initial layout, and the QUIC plan.
//!
//! Measured through URLSession (five runs): seven standard parameters in a
//! cycle whose start varies, `0xff080808 = 07` always last, and no
//! max_idle_timeout, max_udp_payload_size, initial_max_streams_bidi,
//! max_ack_delay, max_datagram_frame_size, version_information or GREASE.

use aegis_browser_profile::{
    BrowserProfile, CidLen, CryptoLayout, InitialPadding, PacketNumberStart, Param, ProfileError,
    QuicInitialPlan, QuicPlan, QuicTransportPlan, TpOrder, Transport,
};

use crate::codepoints::encode_varint;
use crate::require;

/// Starts of the cycle seen in the captures (index into the
/// `rotate_among` list). How the stack picks among them is not captured
/// (`quic_tp_rotation_distribution` in `not_captured`), so nothing else is
/// allowed. The profile stores these starts in interface v1.1a.
pub const OBSERVED_ROTATION_STARTS: [usize; 3] = [0, 4, 5];

/// Packet-number length of every captured Initial (stack default).
pub const PACKET_NUMBER_LEN: u8 = 1;

/// The private parameter Apple writes last.
pub const APPLE_PRIVATE_TAIL: (u64, u8) = (0xff08_0808, 0x07);

/// Transport recipe in `aegis-quic-boring`: rotate a cycle, append opaque
/// tail parameters, suppress quinn defaults. Not written yet.
pub const PATCH_QUIC_TP_ROTATE_TAIL: &str = "AEGIS-PATCH-PENDING:aegis-quic-boring/tp-rotate-tail";

/// Parameter IDs that may rotate, with their value in the plan.
const ROTATING: [u64; 7] = [0x04, 0x05, 0x06, 0x07, 0x09, 0x0e, 0x0f];

pub(crate) fn validate(t: &QuicTransportPlan, i: &QuicInitialPlan) -> Result<(), ProfileError> {
    require(t.apply, "Apple transport parameters must be applied")?;
    let TpOrder::RotateAmong { ids, starts } = &t.order else {
        return Err(crate::fail("Apple rotates the parameter cycle"));
    };
    require(
        !ids.is_empty()
            && ids.iter().all(|id| ROTATING.contains(id))
            && ids
                .iter()
                .enumerate()
                .all(|(at, id)| !ids[..at].contains(id)),
        "the cycle lists distinct standard parameters with values",
    )?;
    require(
        starts
            .iter()
            .copied()
            .map(usize::from)
            .eq(OBSERVED_ROTATION_STARTS)
            && starts.iter().all(|s| usize::from(*s) < ids.len()),
        "observed rotation starts index the cycle",
    )?;
    require(
        !ids.contains(&0x0f) || i.scid_len == 0,
        "initial_source_connection_id in the cycle is empty (SCID length 0)",
    )?;
    require(
        matches!(t.initial_max_streams_uni, Param::Value(_))
            && matches!(t.active_connection_id_limit, Param::Value(_)),
        "initial_max_streams_uni and active_connection_id_limit are measured",
    )?;
    validate_absent(t)?;
    require(
        t.extra.is_empty()
            && t.extra_tail.len() == 1
            && t.extra_tail[0].0 == APPLE_PRIVATE_TAIL.0
            && t.extra_tail[0].1 == [APPLE_PRIVATE_TAIL.1],
        "only the private 0xff080808 = 07 parameter, always last",
    )?;
    validate_initial(i)
}

fn validate_absent(t: &QuicTransportPlan) -> Result<(), ProfileError> {
    require(
        matches!(t.max_idle_timeout_ms, Param::Absent)
            && matches!(t.max_udp_payload_size, Param::Absent)
            && matches!(t.initial_max_streams_bidi, Param::Absent)
            && matches!(t.max_ack_delay_ms, Param::Absent)
            && matches!(t.min_ack_delay, Param::Absent)
            && matches!(t.google_initial_rtt, Param::Absent)
            && matches!(t.grease_params, Param::Absent),
        "Apple omits 0x01, 0x03, 0x08, max_ack_delay, min_ack_delay, Google and GREASE",
    )?;
    require(
        !t.grease_quic_bit
            && t.max_datagram_frame_size.is_none()
            && t.version_information.is_none()
            && t.google_connection_options.is_none(),
        "Apple sends no grease_quic_bit, datagram size, version_information or Google options",
    )
}

fn validate_initial(i: &QuicInitialPlan) -> Result<(), ProfileError> {
    require(
        matches!(i.dcid_len, CidLen::Fixed(8)) && i.scid_len == 0,
        "Apple DCID is 8 bytes and SCID empty",
    )?;
    require(
        matches!(i.first_packet_number, PacketNumberStart::Fixed(0)),
        "Apple numbers Initial packets from 0",
    )?;
    require(
        i.datagram_size == 1200,
        "Apple Initial datagrams are 1200 bytes",
    )?;
    require(
        matches!(i.padding, InitialPadding::PaddingFrames)
            && matches!(i.crypto_layout, CryptoLayout::InOrder),
        "CRYPTO in order, PADDING frames inside the packet",
    )
}

pub(crate) fn plan(p: &BrowserProfile) -> QuicPlan {
    QuicPlan {
        hello: p.quic.hello.clone(),
        transport: p.quic.transport.clone(),
        initial: p.quic.initial.clone(),
        required_stack_patches: required_patches(p),
    }
}

fn required_patches(p: &BrowserProfile) -> Vec<String> {
    let mut out = crate::tls::plan(p, Transport::Quic).required_stack_patches;
    out.push(PATCH_QUIC_TP_ROTATE_TAIL.to_owned());
    out
}

fn value_of(t: &QuicTransportPlan, id: u64) -> Vec<u8> {
    let param = |p: &Param<u64>| match p {
        Param::Value(v) => encode_varint(*v),
        // validate() refuses a rotating parameter without a value.
        Param::Absent | Param::Stack => Vec::new(),
    };
    match id {
        0x04 => encode_varint(t.initial_max_data),
        0x05 => encode_varint(t.initial_max_stream_data_bidi_local),
        0x06 => encode_varint(t.initial_max_stream_data_bidi_remote),
        0x07 => encode_varint(t.initial_max_stream_data_uni),
        0x09 => param(&t.initial_max_streams_uni),
        0x0e => param(&t.active_connection_id_limit),
        _ => Vec::new(), // 0x0f: empty initial_source_connection_id
    }
}

/// The parameter list of one connection: the cycle starting at
/// `starts[pick % starts.len()]` from the profile (the caller supplies the
/// randomness), then the tail. Empty if the order is not a rotation.
pub fn ordered_params(t: &QuicTransportPlan, pick: usize) -> Vec<(u64, Vec<u8>)> {
    let TpOrder::RotateAmong { ids, starts } = &t.order else {
        return Vec::new();
    };
    if ids.is_empty() || starts.is_empty() || starts.iter().any(|s| usize::from(*s) >= ids.len()) {
        return Vec::new();
    }
    let start = usize::from(starts[pick % starts.len()]);
    let mut out: Vec<(u64, Vec<u8>)> = ids[start..]
        .iter()
        .chain(&ids[..start])
        .map(|id| (*id, value_of(t, *id)))
        .collect();
    out.extend(t.extra_tail.iter().cloned());
    out
}

/// Wire bytes of the `quic_transport_parameters` extension body.
pub fn encode_params(t: &QuicTransportPlan, pick: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for (id, body) in ordered_params(t, pick) {
        out.extend(encode_varint(id));
        out.extend(encode_varint(body.len() as u64));
        out.extend(body);
    }
    out
}
