//! End-to-end check on the ClientHello this crate actually emits.
//!
//! The session is driven far enough to produce its first flight, the CRYPTO
//! bytes are parsed back, and the result is asserted to be Chrome-shaped:
//! TLS 1.3-only, Chrome's three suites, GREASE, X25519MLKEM768 first, ALPN h3,
//! and the QUIC transport-parameters extension. The JA4 is printed so it can be
//! diffed against a live Chrome capture (the M1 DONE gate). The transport
//! parameters are compared with raw bytes from live Chrome 157 Initials.

#![cfg(feature = "boring")]

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use aegis_quic_boring::config::ctx::Trust;
use aegis_quic_boring::fingerprint::clienthello::{ext, parse};
use aegis_quic_boring::fingerprint::ja4::{compute, Transport};
use aegis_quic_boring::session::client_config::ChromeQuicClientConfig;
use quinn_proto::crypto::ClientConfig;
use quinn_proto::transport_parameters::TransportParameters;

#[allow(non_snake_case)]
extern "C" {
    /// Defined only by the vendored, patched AWS-LC
    /// (`third_party/aws-lc-sys/AEGIS-PATCH.md`).
    fn AEGIS_aws_lc_sys_chrome157_patch() -> *const std::ffi::c_char;
}

/// The QUIC stack links the vendored Chrome 157 AWS-LC patch, the source of
/// the opaque-extension placement checked below. A stock or system AWS-LC
/// lacks the marker and this test binary does not link.
#[test]
fn linked_aws_lc_is_the_vendored_chrome_157_patch() {
    // SAFETY: the marker returns a pointer to a static NUL-terminated string.
    let marker = unsafe { std::ffi::CStr::from_ptr(AEGIS_aws_lc_sys_chrome157_patch()) };
    assert_eq!(
        marker.to_str().unwrap(),
        "aegis-aws-lc-sys-0.44.0-chrome157-r2"
    );
}

/// Drive a fresh session and return its first-flight CRYPTO bytes.
fn client_hello_bytes(server_name: &str) -> Vec<u8> {
    let config = Arc::new(
        ChromeQuicClientConfig::new(vec![b"h3".to_vec()], Trust::System)
            .expect("build Chrome QUIC client config"),
    );
    // `TransportParameters::default()` is crate-private, so decode the block
    // an enrolled Quinn endpoint writes, including its required
    // `initial_source_connection_id`.
    let params = support::enrolled_client_parameters();
    let mut session = config
        .start_session(1, server_name, &params)
        .expect("start session");

    let mut buf = Vec::new();
    session.write_handshake(&mut buf);
    assert!(!buf.is_empty(), "session produced no ClientHello");
    buf
}

#[test]
fn emits_a_chrome_shaped_quic_client_hello() {
    let bytes = client_hello_bytes("example.com");
    let hello = parse(&bytes).expect("parse our own ClientHello");

    // TLS 1.3 only — QUIC forbids anything older (RFC 9001 §4.2).
    assert_eq!(hello.max_version(), 0x0304, "must offer TLS 1.3");
    assert!(
        !hello.supported_versions.contains(&0x0303),
        "must not offer TLS 1.2 on QUIC: {:04x?}",
        hello.supported_versions
    );

    // Independent Chrome QUIC capture, 2026-11-06. These are the wire values,
    // not a read-back of the profile.
    const CAPTURED_CIPHERS: [u16; 3] = [0x1301, 0x1302, 0x1303];
    const CAPTURED_GROUPS: [u16; 4] = [0x11ec, 0x001d, 0x0017, 0x0018];
    const CAPTURED_SIGALGS: [u16; 9] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
    ];
    assert_eq!(
        hello.real_cipher_suites(),
        CAPTURED_CIPHERS,
        "cipher suites/order differ from the Chrome capture"
    );
    assert!(
        !hello.uses_grease(),
        "QUIC capture has no GREASE: ciphers={:04x?} exts={:04x?}",
        hello.cipher_suites,
        hello.extensions
    );
    assert_eq!(
        hello.supported_groups, CAPTURED_GROUPS,
        "supported groups differ from the Chrome capture"
    );
    assert_eq!(
        hello.signature_algorithms, CAPTURED_SIGALGS,
        "signature algorithms differ from the Chrome capture"
    );

    // HTTP/3 and the QUIC transport parameters extension.
    assert_eq!(hello.alpn, vec![b"h3".to_vec()], "ALPN must be h3");
    assert!(
        hello.has_extension(ext::QUIC_TRANSPORT_PARAMETERS),
        "quic_transport_parameters (57) missing: {:?}",
        hello.extensions
    );
    assert_eq!(hello.server_name.as_deref(), Some("example.com"));

    let ja4 = compute(&hello, Transport::Quic);
    println!("AEGIS QUIC JA4  = {ja4}");
    println!("  ciphers  = {}", ja4.cipher_input);
    println!("  ext+sig  = {}", ja4.extension_input);

    // The `a` segment is fully determined by the profile, so pin it here; the
    // b/c hashes are compared against a live Chrome capture separately.
    assert!(ja4.a.starts_with("q13d"), "JA4_a = {}", ja4.a);
    assert!(ja4.a.ends_with("h3"), "JA4_a = {}", ja4.a);
}

/// Extension order must vary between connections (Chrome permutes), while the
/// order-independent parts of the fingerprint stay identical.
#[test]
fn extension_order_is_permuted_but_ja4_is_stable() {
    let mut orders = std::collections::HashSet::new();
    let mut ja4s = std::collections::HashSet::new();

    for _ in 0..12 {
        let hello = parse(&client_hello_bytes("example.com")).unwrap();
        orders.insert(hello.real_extensions());
        ja4s.insert(compute(&hello, Transport::Quic).to_string());
    }

    assert!(
        orders.len() > 1,
        "extension order never changed — the Chrome QUIC capture permutes extensions"
    );
    assert_eq!(
        ja4s.len(),
        1,
        "JA4 must be stable across permutations, got {ja4s:?}"
    );
}

/// A literal IP destination must not carry SNI (browsers omit it), which JA4
/// records as `i`.
#[test]
fn ip_destination_omits_sni() {
    let hello = parse(&client_hello_bytes("192.0.2.10")).unwrap();
    assert_eq!(hello.server_name, None, "SNI must be omitted for an IP");
    assert!(compute(&hello, Transport::Quic).a.starts_with("q13i"));
}

/// The enrolled QUIC hello carries the same opaque bodies as enrolled TCP.
/// They share the built-in permutation (stock AWS-LC 0.44 appended them).
/// Over 24 flights each takes at least four positions and reaches the first
/// half, and the pair leaves the tail, is apart and comes in both orders.
/// QUIC signatures stay the captured list, with no GREASE and with the
/// trailing `0x0201`.
#[test]
fn quic_client_hello_sends_the_profile_opaque_extensions() {
    let profile = &aegis_chrome_profile::chrome_stable().tls.opaque_extensions;
    assert_eq!(
        profile
            .iter()
            .map(|extension| extension.id)
            .collect::<Vec<_>>(),
        vec![0x12e0, 0xca34]
    );
    const CAPTURED_SIGALGS: [u16; 9] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
    ];
    let mut saw_non_tail = false;
    let mut saw_gap = false;
    let mut relative = std::collections::BTreeSet::new();
    let mut positions = [
        std::collections::BTreeSet::new(),
        std::collections::BTreeSet::new(),
    ];
    let mut first_half = [false; 2];
    for _ in 0..24 {
        let bytes = client_hello_bytes("example.com");
        let hello = parse(&bytes).unwrap();
        assert_eq!(hello.signature_algorithms, CAPTURED_SIGALGS);
        assert!(
            hello
                .signature_algorithms
                .iter()
                .all(|scheme| !aegis_quic_boring::fingerprint::clienthello::is_grease(*scheme)),
            "QUIC signatures have no GREASE"
        );
        for extension in profile {
            assert_eq!(
                extension_body(&bytes, extension.id),
                Some(extension.body.as_slice()),
                "{:#06x} body",
                extension.id
            );
        }
        let ids = hello.real_extensions();
        let early = ids.iter().position(|id| *id == 0x12e0).unwrap();
        let anchors = ids.iter().position(|id| *id == 0xca34).unwrap();
        let mut tail = [ids[ids.len() - 2], ids[ids.len() - 1]];
        tail.sort_unstable();
        if tail != [0x12e0, 0xca34] {
            saw_non_tail = true;
        }
        if early.abs_diff(anchors) != 1 {
            saw_gap = true;
        }
        relative.insert(early < anchors);
        for (slot, position) in [early, anchors].into_iter().enumerate() {
            positions[slot].insert(position);
            first_half[slot] |= position < ids.len() / 2;
        }
    }
    assert!(saw_non_tail, "opaque extensions were always the QUIC tail");
    assert!(saw_gap, "opaque extensions were always adjacent");
    assert_eq!(relative.len(), 2, "both opaque orders occur");
    for (slot, id) in [0x12e0_u16, 0xca34].iter().enumerate() {
        assert!(
            positions[slot].len() >= 4,
            "{id:#06x} took only positions {:?}",
            positions[slot]
        );
        assert!(
            first_half[slot],
            "{id:#06x} never reached the first half: {:?}",
            positions[slot]
        );
    }
}

const VERSION_INFORMATION: u64 = 0x11;

/// Raw `quic_transport_parameters` bodies of three live Chrome 157 QUIC
/// Initials. Browser: Chrome for Testing 157.0.8103.38 mac-arm64, the
/// profile's `measured_chrome` (zip SHA-256 `3406b38b…333caf2f`, executable
/// SHA-256 `33364978…decbc7e6`). Each Initial came from a fresh profile pointed
/// with `--origin-to-force-quic-on` at an unanswered local UDP socket and was
/// decrypted by `capture_quic()` in `scripts/refresh-chrome-profile.py` on
/// mac-builder on 2026-11-15 (CHG-2026-11-15-QUIC-TP-FIXTURE). The Initial header
/// source CID was empty in all three. These are wire bytes, not a read-back of
/// the profile or of this crate. One parameter per line.
const CHROME_157_INITIAL_TRANSPORT_PARAMETERS: [&str; 3] = [
    concat!(
        "050480600000",                         // 0x05
        "030245c0",                             // 0x03
        "010480007530",                         // 0x01
        "0f00",                                 // 0x0f
        "200480010000",                         // 0x20
        "da5ad09aa6c39933097c2c0740cc199c30a2", // GREASE
        "070480600000",                         // 0x07
        "060480600000",                         // 0x06
        "110c00000001000000013aaa7a5a",         // 0x11
        "09024067",                             // 0x09
        "7128084f5249474e4f4950",               // 0x3128
        "040480f00000",                         // 0x04
        "08024064",                             // 0x08
    ),
    concat!(
        "030245c0",                       // 0x03
        "010480007530",                   // 0x01
        "7128084f5249474e4f4950",         // 0x3128
        "ce1720b960837cfc06c068ef378101", // GREASE
        "200480010000",                   // 0x20
        "040480f00000",                   // 0x04
        "070480600000",                   // 0x07
        "08024064",                       // 0x08
        "09024067",                       // 0x09
        "110c000000015aaaca0a00000001",   // 0x11
        "060480600000",                   // 0x06
        "0f00",                           // 0x0f
        "050480600000",                   // 0x05
    ),
    concat!(
        "040480f00000",                 // 0x04
        "7128084f5249474e4f4950",       // 0x3128
        "070480600000",                 // 0x07
        "0f00",                         // 0x0f
        "050480600000",                 // 0x05
        "030245c0",                     // 0x03
        "200480010000",                 // 0x20
        "d965efeccfe2639d01ad",         // GREASE
        "110c00000001000000012a1afa7a", // 0x11
        "09024067",                     // 0x09
        "010480007530",                 // 0x01
        "08024064",                     // 0x08
        "060480600000",                 // 0x06
    ),
];

/// The transport parameters BoringSSL sends are Chrome 157's, not Quinn's.
/// Every non-GREASE parameter of the live captures above is present with the
/// same bytes, including the empty `initial_source_connection_id`, and no
/// other one is. `version_information` (0x11) is compared by shape: chosen
/// version 1, then version 1 and one `0x?a?a?a?a` grease version in either
/// order. Chrome permutes the parameter order per connection, so this hello
/// must too.
///
/// Each capture also carries one GREASE parameter (`31 * N + 27`). Quinn's is
/// dropped by `TransportParameters::read`, so this seam cannot show it; the
/// rewrite unit test asserts that it is kept. On completed connections Chrome
/// also sends Google's `initial_rtt` (0x3127), a per-connection RTT estimate.
/// An unanswered Initial has none, and the enrolled stack does not invent one
/// (a recorded open item).
#[test]
fn quic_transport_parameters_follow_chrome_157() {
    let captures: Vec<Vec<(u64, Vec<u8>)>> = CHROME_157_INITIAL_TRANSPORT_PARAMETERS
        .iter()
        .map(|text| transport_parameters(&hex::decode(text).expect("capture hex")))
        .collect();
    let chrome = non_grease(&captures[0]);
    let chrome_version = version_information(&chrome[&VERSION_INFORMATION]).0;
    let mut chrome_orders = BTreeSet::new();
    let mut chrome_version_orders = BTreeSet::new();
    for capture in &captures {
        assert_eq!(
            capture
                .iter()
                .filter(|(id, _)| is_grease_parameter(*id))
                .count(),
            1,
            "each Chrome capture carries one GREASE parameter"
        );
        let same = non_grease(capture);
        assert_eq!(
            same.keys().collect::<Vec<_>>(),
            chrome.keys().collect::<Vec<_>>()
        );
        for (id, value) in &same {
            if *id != VERSION_INFORMATION {
                assert_eq!(value, &chrome[id], "Chrome captures disagree on {id:#x}");
            }
        }
        let (shape, grease_first) = version_information(&same[&VERSION_INFORMATION]);
        assert_eq!(shape, chrome_version);
        chrome_version_orders.insert(grease_first);
        chrome_orders.insert(non_grease_order(capture));
    }
    assert_eq!(
        chrome_orders.len(),
        captures.len(),
        "the Chrome captures permute their parameters"
    );
    assert_eq!(chrome_version_orders.len(), 2);
    // Spelled out for review. The captured bytes remain the reference.
    assert_eq!(
        chrome.keys().copied().collect::<Vec<_>>(),
        [0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0f, 0x11, 0x20, 0x3128]
    );
    assert!(chrome[&0x0f].is_empty(), "Chrome's source CID is empty");

    let mut orders = BTreeSet::new();
    let mut version_orders = BTreeSet::new();
    for _ in 0..24 {
        let bytes = client_hello_bytes("example.com");
        let raw = extension_body(&bytes, ext::QUIC_TRANSPORT_PARAMETERS)
            .expect("quic_transport_parameters");
        let params = transport_parameters(raw);
        let ours = non_grease(&params);
        assert_eq!(
            ours.len(),
            params
                .iter()
                .filter(|(id, _)| !is_grease_parameter(*id))
                .count(),
            "duplicate transport parameter: {params:02x?}"
        );
        assert_eq!(
            ours.keys().collect::<Vec<_>>(),
            chrome.keys().collect::<Vec<_>>(),
            "transport parameter set differs from Chrome 157"
        );
        for (id, value) in &chrome {
            if *id != VERSION_INFORMATION {
                assert_eq!(&ours[id], value, "{id:#x} differs from Chrome 157");
            }
        }
        let (shape, grease_first) = version_information(&ours[&VERSION_INFORMATION]);
        assert_eq!(
            shape, chrome_version,
            "version_information differs from Chrome 157"
        );
        version_orders.insert(grease_first);
        orders.insert(non_grease_order(&params));
        TransportParameters::read(quinn_proto::Side::Server, &mut &*raw)
            .expect("a quinn server accepts this parameter block");
    }
    assert!(
        orders.len() > 1,
        "transport parameter order never changed; Chrome 157 permutes it"
    );
    assert_eq!(
        version_orders.len(),
        2,
        "both version_information orders occur, as in the Chrome captures"
    );
}

/// Before CHG-2026-11-15-QUIC-TP-FIXTURE this file built its hello from a
/// block with only `initial_max_data`. Chrome 157 always sends
/// `initial_source_connection_id`, empty like its Initial header source CID
/// (captures above), and RFC 9000 section 7.3 requires a client to send it.
/// The rewrite refuses a block without it, or with Quinn's default 8-byte CID,
/// before BoringSSL has a ClientHello to send.
#[test]
fn a_block_without_chrome_157_source_cid_is_refused_before_the_hello() {
    let config = Arc::new(
        ChromeQuicClientConfig::new(vec![b"h3".to_vec()], Trust::System)
            .expect("build Chrome QUIC client config"),
    );
    let missing: &[u8] = &[0x04, 0x02, 0x43, 0xe8];
    let quinn_default: &[u8] = &[0x04, 0x02, 0x43, 0xe8, 0x0f, 0x08, 1, 2, 3, 4, 5, 6, 7, 8];
    for encoded in [missing, quinn_default] {
        let params = TransportParameters::read(quinn_proto::Side::Server, &mut &encoded[..])
            .expect("decode transport parameters");
        assert!(
            config
                .clone()
                .start_session(1, "example.com", &params)
                .is_err(),
            "{encoded:02x?} reached BoringSSL"
        );
    }
}

fn is_grease_parameter(id: u64) -> bool {
    id % 31 == 27
}

fn non_grease(params: &[(u64, Vec<u8>)]) -> BTreeMap<u64, Vec<u8>> {
    params
        .iter()
        .filter(|(id, _)| !is_grease_parameter(*id))
        .cloned()
        .collect()
}

fn non_grease_order(params: &[(u64, Vec<u8>)]) -> Vec<u64> {
    params
        .iter()
        .map(|(id, _)| *id)
        .filter(|id| !is_grease_parameter(*id))
        .collect()
}

/// `version_information` without its random parts: the chosen version, the
/// other versions that are not GREASE, and how many GREASE versions follow.
/// The flag says whether a GREASE version is listed first.
#[derive(Debug, PartialEq, Eq)]
struct VersionShape {
    chosen: u32,
    available: Vec<u32>,
    grease: usize,
}

fn version_information(value: &[u8]) -> (VersionShape, bool) {
    assert!(
        !value.is_empty() && value.len().is_multiple_of(4),
        "version_information {value:02x?}"
    );
    let labels: Vec<u32> = value
        .chunks(4)
        .map(|chunk| u32::from_be_bytes(chunk.try_into().expect("version label")))
        .collect();
    let is_grease = |label: &u32| label & 0x0f0f_0f0f == 0x0a0a_0a0a;
    let shape = VersionShape {
        chosen: labels[0],
        available: labels[1..]
            .iter()
            .copied()
            .filter(|label| !is_grease(label))
            .collect(),
        grease: labels[1..].iter().filter(|label| is_grease(label)).count(),
    };
    (shape, labels.get(1).is_some_and(is_grease))
}

fn transport_parameters(data: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut offset = 0usize;
    let mut out = Vec::new();
    while offset < data.len() {
        let (id, next) = quic_varint(data, offset).unwrap();
        let (len, next) = quic_varint(data, next).unwrap();
        let end = next + len as usize;
        out.push((id, data[next..end].to_vec()));
        offset = end;
    }
    out
}

fn quic_varint(data: &[u8], offset: usize) -> Option<(u64, usize)> {
    let first = *data.get(offset)?;
    let len = 1usize << (first >> 6);
    let bytes = data.get(offset..offset + len)?;
    let mut raw = 0u64;
    for byte in bytes {
        raw = (raw << 8) | u64::from(*byte);
    }
    Some((raw & ((1u64 << (8 * len - 2)) - 1), offset + len))
}

fn extension_body(message: &[u8], kind: u16) -> Option<&[u8]> {
    if message.first().copied() != Some(1) || message.len() < 4 {
        return None;
    }
    let hs_len = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
    let body = message.get(4..4 + hs_len)?;
    let mut offset = 34usize;
    let session = usize::from(*body.get(offset)?);
    offset += 1 + session;
    let suites = u16::from_be_bytes(body.get(offset..offset + 2)?.try_into().ok()?) as usize;
    offset += 2 + suites;
    let compression = usize::from(*body.get(offset)?);
    offset += 1 + compression;
    let ext_len = u16::from_be_bytes(body.get(offset..offset + 2)?.try_into().ok()?) as usize;
    offset += 2;
    let ext_end = offset + ext_len;
    if ext_end > body.len() {
        return None;
    }
    while offset + 4 <= ext_end {
        let id = u16::from_be_bytes([body[offset], body[offset + 1]]);
        let len = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
        offset += 4;
        let data = body.get(offset..offset + len)?;
        offset += len;
        if id == kind {
            return Some(data);
        }
    }
    None
}
