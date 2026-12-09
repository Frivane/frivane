//! Profile parsing and checked-in capture tests.

use std::sync::OnceLock;

use aegis_browser_profile::decode_hex;

use super::*;

/// The catalog's `chrome_stable()` lives in `aegis-browser-catalog`, which
/// depends on this crate. The same bytes parse to the same profile here.
fn chrome_stable() -> &'static ChromeProfile {
    static PROFILE: OnceLock<ChromeProfile> = OnceLock::new();
    PROFILE.get_or_init(|| ChromeProfile::parse(PROFILE_TEXT).expect("checked-in Chrome profile"))
}

#[test]
fn checked_in_profile_parses_and_matches_the_preface_fixture() {
    let profile = ChromeProfile::parse(PROFILE_TEXT).unwrap();
    assert_eq!(profile.schema, 1);
    assert_eq!(profile.tls.signature_algorithms[0], 0x0904);
    assert!(!profile.quic.grease);
    assert!(!profile.quic.ocsp_stapling);
    assert!(!profile.quic.signed_cert_timestamps);
    assert_eq!(profile.http2.connection_window_increment, 15_663_105);
    assert_eq!(
        profile.http2_preface(),
        decode_hex(PREFACE_HEX.trim()).unwrap()
    );
}

#[test]
fn unknown_cipher_group_and_grease_signature_are_rejected() {
    let cipher = PROFILE_TEXT.replacen("\"TLS_AES_128_GCM_SHA256\"", "\"TLS_NOT_A_CIPHER\"", 1);
    assert!(
        ChromeProfile::parse(&cipher)
            .unwrap_err()
            .contains("unknown cipher"),
        "bad cipher"
    );
    let group = PROFILE_TEXT.replacen("\"P-384\"", "\"X448\"", 1);
    assert!(
        ChromeProfile::parse(&group)
            .unwrap_err()
            .contains("unknown group"),
        "bad group"
    );
    let grease = PROFILE_TEXT.replacen("\"0x0403\"", "\"0x0a0a\"", 1);
    assert!(
        ChromeProfile::parse(&grease)
            .unwrap_err()
            .contains("GREASE"),
        "GREASE signature"
    );
}

/// A signature code point neither stack knows used to pass the build and
/// fail the first TLS dial. Both the TCP and the QUIC lists are checked.
#[test]
fn unknown_signature_algorithm_is_rejected() {
    for (section, known) in [("[tls]", "\"0x0904\""), ("[quic]", "\"0x0201\"")] {
        let start = PROFILE_TEXT.find(section).expect("section");
        let at = start + PROFILE_TEXT[start..].find(known).expect("known scheme");
        let mut text = PROFILE_TEXT.to_string();
        text.replace_range(at..at + known.len(), "\"0x0999\"");
        assert!(
            ChromeProfile::parse(&text)
                .unwrap_err()
                .contains("unknown signature algorithm 0x0999"),
            "{section} accepted an unknown signature algorithm"
        );
    }
}

#[test]
fn empty_cipher_list_is_rejected() {
    let mut text = PROFILE_TEXT.to_string();
    text = text.replace(
        "tls13_ciphers = [\"TLS_AES_128_GCM_SHA256\", \"TLS_AES_256_GCM_SHA384\", \"TLS_CHACHA20_POLY1305_SHA256\"]",
        "tls13_ciphers = []",
    );
    assert!(ChromeProfile::parse(&text).is_err());
}

/// A misspelled key must fail, not fall back to a serde default. Every
/// table is covered, including the optional QUIC transport block and the
/// HEADERS priority, whose absence or typo would otherwise be silent.
#[test]
fn unknown_keys_are_rejected_in_every_table() {
    let edits = [
        ("schema = 1\n", "schema = 1\nschemaa = 1\n"),
        ("major = 157\n", "major = 157\nmajorr = 157\n"),
        ("[tls]\n", "[tls]\ngreese = true\n"),
        ("[quic]\n", "[quic]\nalpn_h3 = [\"h3\"]\n"),
        ("apply = true\n", "apply = true\ninitial_max_dta = 1\n"),
        ("exclusive = true\n", "exclusive = true\nwieght = 1\n"),
        ("[http2]\n", "[http2]\nwindow_increment = 1\n"),
        ("id = 1\n", "id = 1\nvaleu = 1\n"),
    ];
    for (from, to) in edits {
        assert_eq!(
            PROFILE_TEXT.matches(from).count(),
            1,
            "fixture anchor {from:?}"
        );
        let text = PROFILE_TEXT.replacen(from, to, 1);
        assert!(
            ChromeProfile::parse(&text).is_err(),
            "unknown key accepted: {to:?}"
        );
    }
    let table = "[http2.headers_priority]\n";
    let start = PROFILE_TEXT.find(table).expect("priority table");
    let end = start + PROFILE_TEXT[start..].find("\n\n").expect("table end") + 2;
    let without = format!("{}{}", &PROFILE_TEXT[..start], &PROFILE_TEXT[end..]);
    assert!(
        ChromeProfile::parse(&without).is_err(),
        "a profile without the HEADERS priority h2 sends was accepted"
    );
}

/// Chrome 157 QUIC Initial transport parameters, 2026-11-06.
/// initial_max_data 15728640, each stream data limit 6291456, 100 bidi
/// streams, 103 uni streams, idle timeout 30000 ms. max_ack_delay absent.
#[test]
fn quic_transport_matches_the_chrome_initial_capture() {
    let transport = &chrome_stable().quic.transport;
    assert!(transport.apply);
    assert!(transport.has_complete_recipe());
    assert_eq!(transport.max_datagram_frame_size, Some(65_536));
    assert_eq!(transport.version_information, Some(true));
    assert_eq!(transport.version_information_grease, Some(true));
    assert_eq!(
        transport.google_connection_options.as_deref(),
        Some("ORIGNOIP")
    );
    assert_eq!(transport.grease_quic_bit, Some(false));
    assert_eq!(transport.source_connection_id_length, Some(0));
    assert_eq!(transport.retain_active_connection_id_limit, Some(false));
    assert_eq!(transport.retain_min_ack_delay, Some(false));
    assert_eq!(transport.retain_google_initial_rtt, Some(true));
    assert_eq!(transport.max_ack_delay_present, Some(false));
    assert_eq!(transport.initial_max_data, Some(15_728_640));
    assert_eq!(transport.initial_max_stream_data, Some(6_291_456));
    assert_eq!(transport.initial_max_streams_bidi, Some(100));
    assert_eq!(transport.initial_max_streams_uni, Some(103));
    assert_eq!(transport.max_idle_timeout_ms, Some(30_000));
    assert_eq!(transport.max_ack_delay_ms, None);
}

/// Wire weight octet of the same fetch POST. The netlog printed 220.
#[test]
fn headers_priority_matches_the_chrome_fetch_post_capture() {
    let priority = chrome_stable()
        .http2
        .headers_priority
        .clone()
        .expect("priority");
    assert!(priority.exclusive);
    assert_eq!(priority.dependency, 0);
    assert_eq!(priority.weight, 219);
}

/// Ordinary header order of a Chrome 157 fetch POST, 2026-11-06.
/// Headless file page, `fetch` POST to example.com, QUIC disabled.
/// The list is the netlog HEADERS frame. Editing the profile does not
/// move it.
#[test]
fn ordinary_header_order_matches_the_chrome_fetch_post_capture() {
    const CAPTURED: [&str; 14] = [
        "content-length",
        "sec-ch-ua-platform",
        "user-agent",
        "sec-ch-ua",
        "content-type",
        "sec-ch-ua-mobile",
        "accept",
        "origin",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-dest",
        "accept-encoding",
        "accept-language",
        "priority",
    ];
    let order: Vec<&str> = chrome_stable()
        .http2
        .header_order
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(order, CAPTURED);
}

/// The opaque extensions are measured data: every captured Chrome 157
/// TCP hello carries each one with exactly the profile's body.
#[test]
fn opaque_extensions_match_every_captured_chrome_hello() {
    let opaque = &chrome_stable().tls.opaque_extensions;
    assert_eq!(
        opaque.iter().map(|ext| ext.id).collect::<Vec<_>>(),
        [0x12e0, 0xca34]
    );
    let fixture = concat!(
        include_str!("../../../aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos.hex"),
        include_str!("../../../aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos-sni.hex"),
    );
    let hellos: Vec<Vec<u8>> = fixture
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| decode_hex(line).unwrap())
        .collect();
    assert!(hellos.len() >= 4, "fixture holds several live hellos");
    let mut positions = std::collections::BTreeSet::new();
    for record in &hellos {
        let extensions = record_extensions(record);
        for ext in opaque {
            let at = extensions
                .iter()
                .position(|(kind, body)| *kind == ext.id && body == &ext.body)
                .unwrap_or_else(|| panic!("hello lacks {:#06x} with the profile body", ext.id));
            positions.insert((ext.id, at));
        }
    }
    // Chrome permutes these two like every other extension.
    assert!(positions.len() > opaque.len(), "positions did not vary");
}

/// Extensions of one ClientHello record, in wire order.
fn record_extensions(record: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let body = &record[5 + 4..];
    let mut at = 2 + 32;
    at += 1 + body[at] as usize;
    at += 2 + u16::from_be_bytes([body[at], body[at + 1]]) as usize;
    at += 1 + body[at] as usize;
    let end = at + 2 + u16::from_be_bytes([body[at], body[at + 1]]) as usize;
    at += 2;
    let mut out = Vec::new();
    while at < end {
        let kind = u16::from_be_bytes([body[at], body[at + 1]]);
        let len = u16::from_be_bytes([body[at + 2], body[at + 3]]) as usize;
        out.push((kind, body[at + 4..at + 4 + len].to_vec()));
        at += 4 + len;
    }
    assert_eq!(at, end);
    out
}

#[test]
fn malformed_opaque_extensions_are_rejected() {
    let anchor = "id = \"0x12e0\"\nbody = \"0000\"\n";
    assert_eq!(PROFILE_TEXT.matches(anchor).count(), 1);
    for (replacement, reason) in [
        ("id = \"0x0a0a\"\nbody = \"0000\"\n", "GREASE"),
        (
            "id = \"0x002b\"\nbody = \"0000\"\n",
            "built by the TLS stack",
        ),
        ("id = \"0xca34\"\nbody = \"0000\"\n", "duplicate"),
        ("id = \"12e0\"\nbody = \"0000\"\n", "0xNNNN"),
        ("id = \"0x12e0\"\nbody = \"000\"\n", "not hex"),
        (
            "id = \"0x12e0\"\nbody = \"0000\"\nkind = 1\n",
            "unknown field",
        ),
    ] {
        let text = PROFILE_TEXT.replacen(anchor, replacement, 1);
        let error = ChromeProfile::parse(&text).unwrap_err();
        assert!(error.contains(reason), "{replacement:?}: {error}");
    }
    let long = format!("id = \"0x12e0\"\nbody = \"{}\"\n", "00".repeat(1025));
    assert!(
        ChromeProfile::parse(&PROFILE_TEXT.replacen(anchor, &long, 1))
            .unwrap_err()
            .contains("too long")
    );
}

#[test]
fn oversized_chrome_profile_is_refused_before_parse() {
    let text = "x".repeat(MAX_PROFILE_TEXT + 1);
    let err = ChromeProfile::parse(&text).unwrap_err();
    assert!(err.contains("size"), "{err}");
}

#[test]
fn deeply_nested_chrome_profile_is_refused_before_parse() {
    // toml 0.8.23 accepts this 64-deep inline array. The profile parser
    // must not.
    let text = format!("a = {}0{}", "[".repeat(64), "]".repeat(64));
    assert!(text.len() <= MAX_PROFILE_TEXT);
    let err = ChromeProfile::parse(&text).unwrap_err();
    assert!(err.contains("nesting"), "{err}");
}

#[test]
fn checked_in_chrome_profile_stays_inside_the_parser_bounds() {
    assert!(PROFILE_TEXT.len() <= MAX_PROFILE_TEXT);
    assert!(profile_nesting(PROFILE_TEXT) <= MAX_PROFILE_NESTING);
    assert!(ChromeProfile::parse(PROFILE_TEXT).is_ok());
}

#[test]
fn canonical_profile_equality_accepts_copies_and_rejects_changed_text() {
    let owned = PROFILE_TEXT.to_owned();
    assert!(!std::ptr::eq(owned.as_str(), PROFILE_TEXT));
    assert!(ChromeProfile::parse(&owned)
        .unwrap()
        .quic
        .transport
        .has_complete_recipe());
    // Same address, different slice length must not select the legacy recipe.
    assert!(
        !ChromeProfile::parse(&PROFILE_TEXT[..PROFILE_TEXT.len() - 1])
            .unwrap()
            .quic
            .transport
            .has_complete_recipe()
    );
    let mut changed = owned;
    changed.replace_range(0..1, "!");
    assert!(ChromeProfile::parse(&changed).is_err());
}
