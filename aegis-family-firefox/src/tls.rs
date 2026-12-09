//! NSS ClientHello rules for TCP and QUIC (spec §1, §3, §4).

use aegis_browser_profile::{
    BrowserProfile, CertCompression, EchAead, EchGreasePlan, EchLen, ExtSlot, ExtensionOrder,
    ProfileError, TlsHello, TlsPlan, Transport,
};

use crate::patches::{
    AWS_LC_DELEGATED_CREDENTIALS, AWS_LC_ECH_GREASE_PARAMS, AWS_LC_EXTENSION_ORDER,
    AWS_LC_KEY_SHARE_GROUPS,
};
use crate::{capabilities, require};

/// AWS-LC patches every Firefox hello needs, TCP and QUIC alike.
pub(crate) const HELLO_PATCHES: [&str; 4] = [
    AWS_LC_ECH_GREASE_PARAMS,
    AWS_LC_DELEGATED_CREDENTIALS,
    AWS_LC_EXTENSION_ORDER,
    AWS_LC_KEY_SHARE_GROUPS,
];

/// Key shares of every Firefox 160 and ESR hello, in wire order.
pub(crate) const KEY_SHARES: [&str; 3] = ["X25519MLKEM768", "X25519", "P-256"];
/// record_size_limit of every hello: 2^14 + 1.
pub(crate) const RECORD_SIZE_LIMIT: u16 = 16385;
/// The two QUIC extensions NSS/neqo always place last, in this order.
pub(crate) const QUIC_FIXED_TAIL: [u16; 2] = [0x0039, 0xfe0d];

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_DELEGATED_CREDENTIALS: u16 = 0x0022;
const EXT_RECORD_SIZE_LIMIT: u16 = 0x001c;
const EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
const EXT_ECH: u16 = 0xfe0d;
const EXT_SESSION_TICKET: u16 = 0x0023;

pub(crate) fn validate(hello: &TlsHello, transport: Transport) -> Result<(), ProfileError> {
    let g = &hello.grease;
    require(
        !(g.cipher
            || g.extensions != 0
            || g.group
            || g.version
            || g.key_share
            || g.signature_algorithm
            || g.quic_transport_param),
        "Firefox sends no GREASE",
    )?;
    require(hello.alps.is_none(), "Firefox sends no ALPS")?;
    require(
        hello.opaque_extensions.is_empty(),
        "Firefox has no opaque extensions",
    )?;
    validate_key_shares(hello)?;
    validate_signatures(hello)?;
    require(
        hello.record_size_limit == Some(RECORD_SIZE_LIMIT),
        "record_size_limit must be 16385",
    )?;
    require(hello.ocsp_stapling, "Firefox asks for OCSP stapling")?;
    require(
        hello.signature_algorithms_wire.is_none(),
        "NSS writes signature_algorithms as listed (no wire-only list)",
    )?;
    validate_ech(&hello.ech_grease)?;
    match transport {
        Transport::Tcp => validate_tcp(hello),
        Transport::Quic => validate_quic(hello),
    }
}

fn validate_key_shares(hello: &TlsHello) -> Result<(), ProfileError> {
    require(
        hello.key_shares.iter().map(String::as_str).eq(KEY_SHARES),
        "key shares must be X25519MLKEM768, X25519, P-256",
    )?;
    require(
        hello.groups.len() >= KEY_SHARES.len()
            && hello.groups[..KEY_SHARES.len()]
                .iter()
                .map(String::as_str)
                .eq(KEY_SHARES),
        "key-share groups must lead supported_groups in the same order",
    )?;
    require(
        hello.x25519_shared_with_hybrid == Some(true),
        "NSS reuses the X25519 key inside the hybrid share (measured)",
    )
}

fn validate_signatures(hello: &TlsHello) -> Result<(), ProfileError> {
    let algs = &hello.signature_algorithms;
    let mut sorted = algs.clone();
    sorted.sort_unstable();
    sorted.dedup();
    require(
        sorted.len() == algs.len(),
        "Firefox lists no signature twice",
    )?;
    require(
        !hello.delegated_credentials.is_empty(),
        "delegated_credentials is measured",
    )?;
    require(
        hello
            .delegated_credentials
            .iter()
            .all(|alg| algs.contains(alg)),
        "delegated credential schemes must be offered signature schemes",
    )
}

fn validate_ech(plan: &EchGreasePlan) -> Result<(), ProfileError> {
    let EchGreasePlan::Explicit { aead, payload_len } = plan else {
        return Err(crate::fail(
            "ECH GREASE must be explicit (NSS random-bit AEAD)",
        ));
    };
    require(
        matches!(aead, EchAead::RandomPerConnection),
        "NSS draws the ECH GREASE AEAD per connection",
    )?;
    let lens: Vec<u16> = match payload_len {
        EchLen::Fixed(len) => vec![*len],
        EchLen::BySni {
            with_sni,
            without_sni,
        } => vec![*with_sni, *without_sni],
        EchLen::OneOf(_) => return Err(crate::fail("NSS ECH payload length is not a choice")),
    };
    // Smallest real inner hello plus the 16-byte tag; the field is u16.
    require(
        lens.iter().all(|len| (17..=1024).contains(len)),
        "ECH payload length bound",
    )
}

fn validate_tcp(hello: &TlsHello) -> Result<(), ProfileError> {
    let ExtensionOrder::Fixed(slots) = &hello.extension_order else {
        return Err(crate::fail("TCP extension order is fixed in every capture"));
    };
    let mut ids = Vec::with_capacity(slots.len());
    for slot in slots {
        match slot {
            ExtSlot::Id(id) => ids.push(*id),
            ExtSlot::Grease => return Err(crate::fail("no GREASE slot in a Firefox order")),
        }
    }
    let mut unique = ids.clone();
    unique.sort_unstable();
    unique.dedup();
    require(unique.len() == ids.len(), "extension listed twice")?;
    require(
        ids.first() == Some(&EXT_SERVER_NAME),
        "server_name leads the order",
    )?;
    require(
        ids.last() == Some(&EXT_ECH),
        "encrypted_client_hello ends the order",
    )?;
    for id in [
        EXT_DELEGATED_CREDENTIALS,
        EXT_RECORD_SIZE_LIMIT,
        EXT_COMPRESS_CERTIFICATE,
        EXT_SESSION_TICKET,
    ] {
        require(
            ids.contains(&id),
            "measured extension missing from the order",
        )?;
    }
    require(
        hello.session_ticket,
        "TCP hello carries an empty session_ticket",
    )?;
    require(hello.alpn == ["h2", "http/1.1"], "TCP ALPN is h2, http/1.1")?;
    require(
        hello.cert_compression
            == [
                CertCompression::Zlib,
                CertCompression::Brotli,
                CertCompression::Zstd,
            ],
        "TCP certificate compression is zlib, brotli, zstd",
    )?;
    require(!hello.tls12_ciphers.is_empty(), "TCP offers TLS 1.2 suites")
}

fn validate_quic(hello: &TlsHello) -> Result<(), ProfileError> {
    require(
        matches!(&hello.extension_order,
                 ExtensionOrder::PermuteWithFixedTail(tail) if tail[..] == QUIC_FIXED_TAIL),
        "QUIC shuffles all but quic_transport_parameters and ECH",
    )?;
    require(hello.tls12_ciphers.is_empty(), "QUIC offers TLS 1.3 only")?;
    require(!hello.session_ticket, "QUIC hello has no session_ticket")?;
    require(
        !hello.signed_cert_timestamps,
        "QUIC hello has no SCT request",
    )?;
    require(hello.alpn == ["h3"], "QUIC ALPN is h3")?;
    require(
        hello.cert_compression
            == [
                CertCompression::Zlib,
                CertCompression::Zstd,
                CertCompression::Brotli,
            ],
        "QUIC certificate compression is zlib, zstd, brotli",
    )
}

pub(crate) fn plan(p: &BrowserProfile, transport: Transport) -> TlsPlan {
    match transport {
        Transport::Tcp => TlsPlan {
            transport,
            hello: p.tls.hello.clone(),
            carrier_alpn_http11: p.tls.carrier_alpn_http11.clone(),
            carrier_alpn_h2: p.tls.carrier_alpn_h2.clone(),
            required_stack_patches: capabilities(&HELLO_PATCHES),
        },
        Transport::Quic => TlsPlan {
            transport,
            hello: p.quic.hello.clone(),
            carrier_alpn_http11: Vec::new(),
            carrier_alpn_h2: Vec::new(),
            required_stack_patches: capabilities(&HELLO_PATCHES),
        },
    }
}
