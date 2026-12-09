//! TLS ClientHello description shared by TCP and QUIC.

use serde::Deserialize;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsHello {
    /// AWS-LC names (`codepoints.rs`), wire order.
    pub tls13_ciphers: Vec<String>,
    /// Empty in QUIC.
    pub tls12_ciphers: Vec<CipherEntry>,
    /// supported_groups, wire order.
    pub groups: Vec<String>,
    /// Explicit; Chrome = [X25519MLKEM768, X25519]; Firefox has three.
    pub key_shares: Vec<String>,
    /// v1.1b: `None` only while `not_captured` names
    /// `x25519_shared_with_hybrid`; Chrome `Some(false)`, Firefox `Some(true)`.
    pub x25519_shared_with_hybrid: Option<bool>,
    /// AWS-LC verify list, no repeats.
    pub signature_algorithms: Vec<u16>,
    /// v1.1: raw wire list when it differs (Safari repeats 0x0805); `None` =
    /// equal to `signature_algorithms`.
    pub signature_algorithms_wire: Option<Vec<u16>>,
    /// v1.1 (ESR, not implemented before the ESR decision).
    pub advertise_only_groups: Vec<String>,
    pub grease: GreasePlan,
    pub extension_order: ExtensionOrder,
    pub ech_grease: EchGreasePlan,
    /// ALPN observed in the browser (TCP: h2,http/1.1; QUIC: h3).
    pub alpn: Vec<String>,
    pub alps: Option<Alps>,
    /// Wire order.
    pub cert_compression: Vec<CertCompression>,
    pub ocsp_stapling: bool,
    pub signed_cert_timestamps: bool,
    /// Safari: false.
    pub session_ticket: bool,
    /// Firefox: Some(16385).
    pub record_size_limit: Option<u16>,
    /// Empty = no extension.
    pub delegated_credentials: Vec<u16>,
    pub opaque_extensions: Vec<OpaqueExtension>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CipherEntry {
    pub name: String,
    pub support: CipherSupport,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CipherSupport {
    Negotiable,
    /// 3DES c008/c012/000a of Safari: offered, refused if chosen.
    AdvertiseOnly,
}

/// One measured extension sent verbatim: code point and exact body.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpaqueExtension {
    pub id: u16,
    /// Lower-case hex in TOML.
    #[serde(deserialize_with = "crate::parse::hex_body")]
    pub body: Vec<u8>,
}

/// Where GREASE goes. Chromium TCP = all true; Firefox = none; Safari = no
/// signature GREASE.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GreasePlan {
    pub cipher: bool,
    /// 0 or 2.
    pub extensions: u8,
    pub group: bool,
    pub version: bool,
    pub key_share: bool,
    pub signature_algorithm: bool,
    pub quic_transport_param: bool,
}

impl GreasePlan {
    pub const NONE: GreasePlan = GreasePlan {
        cipher: false,
        extensions: 0,
        group: false,
        version: false,
        key_share: false,
        signature_algorithm: false,
        quic_transport_param: false,
    };

    pub fn is_none(&self) -> bool {
        *self == Self::NONE
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionOrder {
    /// AWS-LC/BoringSSL `kExtensions` order, no permutation (Safari).
    StackDefault,
    /// Per-connection permutation (Chromium; QUIC Firefox via the tail form).
    Permute,
    /// Explicit order (TCP Firefox); needs an AWS-LC patch.
    Fixed(Vec<ExtSlot>),
    /// v1.1: permute the rest, keep this tail (QUIC Firefox 0x0039, 0xfe0d).
    PermuteWithFixedTail(Vec<u16>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtSlot {
    Id(u16),
    Grease,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EchGreasePlan {
    Off,
    /// Stock AWS-LC: HKDF-SHA256 with AES-128-GCM on hardware AES, else
    /// ChaCha20-Poly1305 (kdf_aead `00010001`/`00010003`); `payload` length
    /// 144/176/208/240. The ECH extension body is the payload plus 42 bytes
    /// (type, kdf_aead, config_id, the 32-byte enc and both lengths), so the
    /// wire shows 186/218/250/282 (v1.1b answer to Edge and Opera).
    StackDefault,
    Explicit {
        aead: EchAead,
        payload_len: EchLen,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EchAead {
    Aes128Gcm,
    ChaCha20Poly1305,
    RandomPerConnection,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EchLen {
    OneOf(Vec<u16>),
    Fixed(u16),
    /// v1.1: NSS length depends on the name; `not_captured` until measured.
    BySni {
        with_sni: u16,
        without_sni: u16,
    },
}

/// Chrome: `new_codepoint = true`, `["h2"]`; only when ALPN offers h2.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alps {
    pub new_codepoint: bool,
    pub protocols: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertCompression {
    Zlib = 1,
    Brotli = 2,
    Zstd = 3,
}

impl CertCompression {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "zlib" => Some(CertCompression::Zlib),
            "brotli" => Some(CertCompression::Brotli),
            "zstd" => Some(CertCompression::Zstd),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            CertCompression::Zlib => "zlib",
            CertCompression::Brotli => "brotli",
            CertCompression::Zstd => "zstd",
        }
    }
}

/// TCP profile.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsProfile {
    pub hello: TlsHello,
    /// Carrier policy, not a browser observation (old `alpn_http11`).
    pub carrier_alpn_http11: Vec<String>,
    /// Carrier policy, not a browser observation (old `alpn_h2`).
    pub carrier_alpn_h2: Vec<String>,
}
