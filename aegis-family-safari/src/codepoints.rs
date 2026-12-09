//! Code points the Safari rules need beyond the shared schema crate, and
//! AWS-LC's fixed extension order.

/// The client extension order AWS-LC 0.44 (and BoringSSL) writes when
/// permutation is off: `kExtensions` in `ssl/extensions.cc`. Safari's order
/// is this list minus the extensions the hello does not carry
/// ([`crate::tls::stack_extension_order`]). The constant is checked against
/// the vendored source text by `scripts/qa/safari-fixtures/check.py`.
pub const AWS_LC_EXTENSION_ORDER: [u16; 25] = [
    0x0000, // server_name
    0xfe0d, // encrypted_client_hello
    0x0017, // extended_master_secret
    0xff01, // renegotiation_info
    0x000a, // supported_groups
    0x000b, // ec_point_formats
    0x0023, // session_ticket
    0x0010, // application_layer_protocol_negotiation
    0x0005, // status_request
    0x000d, // signature_algorithms
    0x3374, // next_protocol_negotiation
    0x0012, // signed_certificate_timestamp
    0x7550, // channel_id
    0x000e, // use_srtp
    0x0033, // key_share
    0x002d, // psk_key_exchange_modes
    0x002a, // early_data
    0x002b, // supported_versions
    0x002c, // cookie
    0x0039, // quic_transport_parameters
    0xffa5, // quic_transport_parameters (legacy draft)
    0x001b, // compress_certificate
    0x0022, // delegated_credential
    0x44cd, // application_settings (new code point)
    0x4469, // application_settings (old code point)
];

/// Extensions a Safari hello never carries: session tickets, ECH (and its
/// GREASE), ALPS under either code point.
pub const FORBIDDEN_EXTENSIONS: [u16; 4] = [0x0023, 0xfe0d, 0x44cd, 0x4469];

/// TLS 1.2 suites that carry 3DES, by the names the profile uses. AWS-LC
/// 0.44 implements only `DES-CBC3-SHA`; the other two are not in its table.
/// Safari advertises all three and negotiates none.
pub const TRIPLE_DES_SUITES: [(&str, u16); 3] = [
    ("ECDHE-ECDSA-DES-CBC3-SHA", 0xc008),
    ("ECDHE-RSA-DES-CBC3-SHA", 0xc012),
    ("DES-CBC3-SHA", 0x000a),
];

/// RFC 8701 GREASE value (`0x?a?a` with equal bytes).
pub fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

/// Decode an even-length lowercase or uppercase hex string.
pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

/// Minimal QUIC variable-length integer encoding (RFC 9000 §16).
pub fn encode_varint(value: u64) -> Vec<u8> {
    match value {
        0..=0x3f => vec![value as u8],
        0x40..=0x3fff => (value as u16 | 0x4000).to_be_bytes().to_vec(),
        0x4000..=0x3fff_ffff => (value as u32 | 0x8000_0000).to_be_bytes().to_vec(),
        _ => (value | 0xc000_0000_0000_0000).to_be_bytes().to_vec(),
    }
}
