//! neqo QUIC transport parameters and first Initial (spec §3).

use aegis_browser_profile::{
    BrowserProfile, CidLen, CryptoLayout, InitialPadding, PacketNumberStart, Param, ProfileError,
    QuicInitialPlan, QuicPlan, QuicTransportPlan, TpOrder, VersionSlot,
};

use crate::patches::QUINN_FIREFOX_INITIAL;
use crate::tls::HELLO_PATCHES;
use crate::{capabilities, require};

/// draft-ietf-quic-ack-frequency-02 code point that neqo still sends.
pub(crate) const MIN_ACK_DELAY_DRAFT02: u64 = 0xff02_de1a;
/// Every captured neqo Initial datagram.
pub(crate) const DATAGRAM_SIZE: u16 = 1252;
/// neqo client source connection ID length in Firefox.
pub(crate) const SCID_LEN: u8 = 3;

pub(crate) fn validate(t: &QuicTransportPlan, i: &QuicInitialPlan) -> Result<(), ProfileError> {
    require(t.apply, "Firefox transport parameters must be applied")?;
    require(
        matches!(t.order, TpOrder::Fixed),
        "neqo keeps one parameter order",
    )?;
    require(
        matches!(t.grease_params, Param::Absent),
        "neqo sends no GREASE parameter",
    )?;
    require(!t.grease_quic_bit, "no grease_quic_bit in the captures")?;
    require(
        t.google_connection_options.is_none(),
        "no Google connection options",
    )?;
    require(
        matches!(t.google_initial_rtt, Param::Absent),
        "no Google initial RTT",
    )?;
    require(
        matches!(t.max_udp_payload_size, Param::Absent),
        "neqo omits max_udp_payload_size",
    )?;
    require(
        matches!(t.max_ack_delay_ms, Param::Value(20)),
        "max_ack_delay is 20 ms",
    )?;
    require(
        matches!(t.active_connection_id_limit, Param::Value(8)),
        "active_connection_id_limit is 8",
    )?;
    require(
        matches!(&t.min_ack_delay, Param::Value(m) if m.codepoint == MIN_ACK_DELAY_DRAFT02),
        "min_ack_delay uses the draft-02 code point",
    )?;
    require(
        t.max_datagram_frame_size == Some(65535),
        "max_datagram_frame_size is 65535",
    )?;
    require(
        t.extra_tail.is_empty(),
        "neqo has no always-last private parameter",
    )?;
    require(
        t.initial_max_stream_data_bidi_local > t.initial_max_stream_data_bidi_remote,
        "neqo gives the local bidi stream the larger window",
    )?;
    validate_versions(t)?;
    validate_initial(i)
}

fn validate_versions(t: &QuicTransportPlan) -> Result<(), ProfileError> {
    let Some(v) = &t.version_information else {
        return Err(crate::fail("neqo sends version_information"));
    };
    require(v.chosen == 1, "chosen version is QUIC v1")?;
    require(
        !v.shuffle_available,
        "neqo does not shuffle available versions",
    )?;
    require(
        matches!(v.available.first(), Some(VersionSlot::Grease))
            && matches!(v.available.last(), Some(VersionSlot::V1)),
        "available versions are GREASE first and v1 last",
    )
}

fn validate_initial(i: &QuicInitialPlan) -> Result<(), ProfileError> {
    require(
        matches!(i.dcid_len, CidLen::NeqoBiased { min: 8, max: 20 }),
        "DCID length follows neqo generate_initial (8..=20, biased to 8)",
    )?;
    require(
        i.scid_len == SCID_LEN,
        "neqo source connection ID is 3 bytes",
    )?;
    require(
        matches!(
            i.first_packet_number,
            PacketNumberStart::NeqoRandomized { min: 1, max: 1024 }
        ),
        "first packet number follows neqo randomize_first_pn",
    )?;
    require(
        i.datagram_size == DATAGRAM_SIZE,
        "Initial datagrams are 1252 bytes",
    )?;
    require(
        matches!(i.padding, InitialPadding::ZerosAfterPacket),
        "neqo pads with zeros after the packet",
    )?;
    require(
        matches!(i.crypto_layout, CryptoLayout::GeckoTailHeadMiddle),
        "neqo slices CRYPTO in the middle of the SNI",
    )
}

pub(crate) fn plan(p: &BrowserProfile) -> QuicPlan {
    QuicPlan {
        hello: p.quic.hello.clone(),
        transport: p.quic.transport.clone(),
        initial: p.quic.initial.clone(),
        required_stack_patches: capabilities(&[
            HELLO_PATCHES[0],
            HELLO_PATCHES[1],
            HELLO_PATCHES[2],
            HELLO_PATCHES[3],
            QUINN_FIREFOX_INITIAL,
        ]),
    }
}
