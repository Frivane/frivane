//! Validated Chrome profile types.

use serde::Deserialize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChromeProfile {
    pub schema: u32,
    pub measured_chrome: String,
    pub measured_on: String,
    pub user_agent: UserAgent,
    pub tls: TlsProfile,
    pub quic: QuicProfile,
    pub http2: Http2Profile,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAgent {
    pub major: u32,
    pub windows: String,
    pub macos: String,
    pub linux: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsProfile {
    pub grease: bool,
    pub permute_extensions: bool,
    pub ech_grease: bool,
    pub ocsp_stapling: bool,
    pub signed_cert_timestamps: bool,
    pub alps_new_codepoint: bool,
    pub tls13_ciphers: Vec<String>,
    pub tls12_ciphers: Vec<String>,
    pub groups: Vec<String>,
    pub signature_algorithms: Vec<u16>,
    pub cert_compression: Vec<String>,
    /// Fixed legacy-carrier offer; it is not a standalone Chrome observation.
    pub alpn_http11: Vec<String>,
    /// Fixed gRPC-carrier offer; it is not a standalone Chrome observation.
    pub alpn_h2: Vec<String>,
    /// The TCP ClientHello offer bound to the browser field capture.
    pub alpn_h2_http11: Vec<String>,
    /// Measured extensions with no native AWS-LC builder, in profile order.
    pub opaque_extensions: Vec<OpaqueExtension>,
}

/// The source of an ALPN field's claim. An installed carrier still needs its
/// own exact-wire and no-leak acceptance after selecting a signed profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsAlpnProvenance {
    BrowserObserved,
    CarrierPolicy,
}

pub fn tls_alpn_provenance(field: &str) -> Option<TlsAlpnProvenance> {
    match field {
        "alpn_h2_http11" => Some(TlsAlpnProvenance::BrowserObserved),
        "alpn_http11" | "alpn_h2" => Some(TlsAlpnProvenance::CarrierPolicy),
        _ => None,
    }
}

impl TlsProfile {
    pub fn carrier_http11_offer(&self) -> Option<&[String]> {
        matches!(self.alpn_http11.as_slice(), [protocol] if protocol == "http/1.1")
            .then_some(self.alpn_http11.as_slice())
    }

    pub fn carrier_h2_offer(&self) -> Option<&[String]> {
        matches!(self.alpn_h2.as_slice(), [protocol] if protocol == "h2")
            .then_some(self.alpn_h2.as_slice())
    }
}

/// One measured ClientHello extension sent verbatim: its code point and the
/// exact extension body Chrome sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueExtension {
    pub id: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicProfile {
    pub grease: bool,
    pub permute_extensions: bool,
    pub ech_grease: bool,
    pub ocsp_stapling: bool,
    pub signed_cert_timestamps: bool,
    pub alps_new_codepoint: bool,
    pub tls13_ciphers: Vec<String>,
    pub groups: Vec<String>,
    pub signature_algorithms: Vec<u16>,
    pub cert_compression: Vec<String>,
    pub alpn: Vec<String>,
    pub transport: QuicTransport,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct QuicTransport {
    #[serde(default)]
    pub apply: bool,
    #[serde(default)]
    pub initial_max_data: Option<u64>,
    #[serde(default)]
    pub initial_max_stream_data: Option<u64>,
    #[serde(default)]
    pub initial_max_streams_bidi: Option<u64>,
    #[serde(default)]
    pub initial_max_streams_uni: Option<u64>,
    #[serde(default)]
    pub max_idle_timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_ack_delay_ms: Option<u64>,
    /// Explicit, content-addressed endpoint and extra-parameter recipe for
    /// future profiles. The checked-in Chrome 157 text predates these fields;
    /// only those exact legacy bytes receive its measured recipe below.
    #[serde(default)]
    pub max_datagram_frame_size: Option<u64>,
    #[serde(default)]
    pub version_information: Option<bool>,
    #[serde(default)]
    pub version_information_grease: Option<bool>,
    /// Empty string explicitly means that this parameter is absent.
    #[serde(default)]
    pub google_connection_options: Option<String>,
    #[serde(default)]
    pub grease_quic_bit: Option<bool>,
    #[serde(default)]
    pub source_connection_id_length: Option<u8>,
    #[serde(default)]
    pub retain_active_connection_id_limit: Option<bool>,
    #[serde(default)]
    pub retain_min_ack_delay: Option<bool>,
    #[serde(default)]
    pub retain_google_initial_rtt: Option<bool>,
    /// Makes an absent `max_ack_delay_ms` an explicit measured decision.
    #[serde(default)]
    pub max_ack_delay_present: Option<bool>,
}

impl QuicTransport {
    // Keep recipe initialization at one call boundary for parser consumers.
    #[inline(never)]
    pub(crate) fn legacy_chrome_157_recipe(&mut self) {
        self.max_datagram_frame_size = Some(65_536);
        self.version_information = Some(true);
        self.version_information_grease = Some(true);
        self.google_connection_options = Some("ORIGNOIP".to_owned());
        self.grease_quic_bit = Some(false);
        self.source_connection_id_length = Some(0);
        self.retain_active_connection_id_limit = Some(false);
        self.retain_min_ack_delay = Some(false);
        self.retain_google_initial_rtt = Some(true);
        self.max_ack_delay_present = Some(false);
    }

    /// Structural completeness is not field qualification. Production must
    /// independently authenticate the catalog ID before using these values.
    pub fn has_complete_recipe(&self) -> bool {
        self.apply
            && self.initial_max_data.is_some()
            && self.initial_max_stream_data.is_some()
            && self.initial_max_streams_bidi.is_some()
            && self.initial_max_streams_uni.is_some()
            && self.max_idle_timeout_ms.is_some()
            && self.max_datagram_frame_size.is_some()
            && self.version_information.is_some()
            && self.version_information_grease.is_some()
            && self.google_connection_options.is_some()
            && self.grease_quic_bit.is_some()
            && self.source_connection_id_length.is_some()
            && self.retain_active_connection_id_limit.is_some()
            && self.retain_min_ack_delay.is_some()
            && self.retain_google_initial_rtt.is_some()
            && self.max_ack_delay_present.is_some()
            && self.max_ack_delay_present != Some(self.max_ack_delay_ms.is_none())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http2Profile {
    pub connection_window_increment: u32,
    pub pseudo_header_order: Vec<String>,
    pub header_order: Vec<String>,
    pub headers_priority: Option<HeadersPriority>,
    pub settings: Vec<Http2Setting>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadersPriority {
    pub exclusive: bool,
    pub dependency: u32,
    pub weight: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http2Setting {
    pub id: u16,
    pub value: u32,
}

impl TlsProfile {
    pub fn tls13_cipher_string(&self) -> String {
        self.tls13_ciphers.join(":")
    }

    pub fn tls12_cipher_string(&self) -> String {
        self.tls12_ciphers.join(":")
    }

    pub fn groups_string(&self) -> String {
        self.groups.join(":")
    }

    pub fn wire(&self, protocols: &[String]) -> Vec<Vec<u8>> {
        protocols
            .iter()
            .map(|protocol| protocol.as_bytes().to_vec())
            .collect()
    }
}

impl QuicProfile {
    pub fn tls13_cipher_string(&self) -> String {
        self.tls13_ciphers.join(":")
    }

    pub fn groups_string(&self) -> String {
        self.groups.join(":")
    }

    pub fn alpn_wire(&self) -> Vec<Vec<u8>> {
        self.alpn
            .iter()
            .map(|protocol| protocol.as_bytes().to_vec())
            .collect()
    }
}
