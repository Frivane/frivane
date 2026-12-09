//! QUIC ClientHello, transport parameters and the first Initial.

use serde::Deserialize;

use super::tls::TlsHello;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuicProfile {
    pub hello: TlsHello,
    pub transport: QuicTransportPlan,
    pub initial: QuicInitialPlan,
}

/// Where a parameter comes from: not on the wire, keep what quinn wrote, or
/// an own value.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Param<T> {
    Absent,
    Stack,
    Value(T),
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuicTransportPlan {
    pub apply: bool,
    pub max_idle_timeout_ms: Param<u64>,
    /// Chrome: Stack (quinn 1472); Apple: Absent.
    pub max_udp_payload_size: Param<u64>,
    pub initial_max_data: u64,
    pub initial_max_stream_data_bidi_local: u64,
    pub initial_max_stream_data_bidi_remote: u64,
    pub initial_max_stream_data_uni: u64,
    pub initial_max_streams_bidi: Param<u64>,
    pub initial_max_streams_uni: Param<u64>,
    /// Chrome: Absent (old `max_ack_delay_present = false`).
    pub max_ack_delay_ms: Param<u64>,
    /// Chrome: Absent (old retain = false); Firefox 8; Apple 64.
    pub active_connection_id_limit: Param<u64>,
    /// Chrome: Absent; Firefox draft-02 0xff02de1a = 1000.
    pub min_ack_delay: Param<MinAckDelay>,
    /// 0x2ab2.
    pub grease_quic_bit: bool,
    /// Chrome: Stack (keep it when the stack wrote it).
    pub google_initial_rtt: Param<u64>,
    /// Chrome 65536, Firefox 65535, Apple None.
    pub max_datagram_frame_size: Option<u64>,
    pub version_information: Option<VersionInformation>,
    /// Chrome ORIGNOIP, Edge/Opera ORIG; None = no 0x3128.
    pub google_connection_options: Option<String>,
    /// Chrome: Stack (one quinn parameter); Firefox: Absent.
    pub grease_params: Param<u8>,
    /// Private or unparsed: Firefox 0x1d empty. TOML: `{ id, body = "hex" }`.
    #[serde(deserialize_with = "crate::parse::tp_entries")]
    pub extra: Vec<(u64, Vec<u8>)>,
    /// v1.1: always last, in this order (Apple 0xff080808 = 07).
    #[serde(deserialize_with = "crate::parse::tp_entries")]
    pub extra_tail: Vec<(u64, Vec<u8>)>,
    pub order: TpOrder,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinAckDelay {
    pub codepoint: u64,
    pub micros: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionInformation {
    pub chosen: u32,
    pub available: Vec<VersionSlot>,
    pub shuffle_available: bool,
}

/// Chrome: [V1, Grease] shuffled; Firefox: [Grease, V2, V1]; ESR without V2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionSlot {
    V1,
    V2,
    Grease,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TpOrder {
    /// Chrome.
    Shuffle,
    /// Firefox.
    Fixed,
    /// v1.1a (Apple): `ids` is the cycle order, `starts` the admitted start
    /// offsets (0, 4, 5 seen; the distribution is `not_captured`).
    RotateAmong { ids: Vec<u64>, starts: Vec<u8> },
}

/// First Initial layout. Chrome is fixed by the quinn patch constants
/// (`chrome_initial.rs`: DCID 8, datagram 1250, PN 1, chaos); the plan must
/// match them while the patch is not parameterised.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuicInitialPlan {
    pub dcid_len: CidLen,
    /// Chrome 0; Firefox 3 (old `source_connection_id_length`).
    pub scid_len: u8,
    pub first_packet_number: PacketNumberStart,
    /// Chrome 1250, Firefox 1252, Apple 1200.
    pub datagram_size: u16,
    pub padding: InitialPadding,
    pub crypto_layout: CryptoLayout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CidLen {
    Fixed(u8),
    Range(u8, u8),
    /// v1.1, neqo: `max(8, 5 + (v & (v >> 4)))`.
    NeqoBiased {
        min: u8,
        max: u8,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PacketNumberStart {
    Fixed(u64),
    Range(u64, u64),
    /// v1.1, neqo: `1 + (r0 & 31) + 32 * max(0, r1 - 224)`.
    NeqoRandomized {
        min: u64,
        max: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InitialPadding {
    PaddingFrames,
    ZerosAfterPacket,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoLayout {
    InOrder,
    ChromiumChaos,
    GeckoTailHeadMiddle,
}
