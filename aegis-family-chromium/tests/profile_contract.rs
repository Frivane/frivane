use std::collections::BTreeSet;

use aegis_browser_profile::{preface::connection_preface, RequestKind};
use aegis_family_chromium::{
    decode_hex, edge, opera, parse, profile_content_id, record_extensions,
};

const CHROME_ANCHOR: &str =
    "chrome-157.0.8103.38-65346153a95738beffbae2032c42ee63c7c316e8c6df85cf3021a08ed914c9f9";
const EDGE_ID: &str =
    "edge-157.0.4341.60-93052c5abc148b19e23a68733f1538ae9333b58ee2c1bbea80d7b381145e3b66";
const OPERA_ID: &str =
    "opera-140.0.6074.18-6364cb7f56754b64cd75676cff15bb949b875e6521ede52486e99b55e54aeaf9";

#[test]
fn ids_are_not_the_chrome_anchor() {
    let edge_id = edge::profile_id().expect("edge id");
    let opera_id = opera::profile_id().expect("opera id");
    assert_eq!(edge_id, EDGE_ID);
    assert_eq!(opera_id, OPERA_ID);
    assert_ne!(edge_id, CHROME_ANCHOR);
    assert_ne!(opera_id, CHROME_ANCHOR);
    assert!(edge::require_id(CHROME_ANCHOR)
        .expect_err("anchor")
        .contains("unknown browser profile"));
    assert!(opera::require_id(&edge_id)
        .expect_err("cross")
        .contains("unknown browser profile"));
    edge::require_id(&edge_id).expect("edge");
    opera::require_id(&opera_id).expect("opera");
}

#[test]
fn orig_and_opaque_match_the_measurement() {
    let edge_profile = edge::load().expect("edge");
    let opera_profile = opera::load().expect("opera");
    assert_eq!(
        edge_profile
            .quic
            .transport
            .google_connection_options
            .as_deref()
            .unwrap(),
        "ORIG"
    );
    assert_eq!(
        opera_profile
            .quic
            .transport
            .google_connection_options
            .as_deref()
            .unwrap(),
        "ORIG"
    );
    assert!(edge_profile.tls.hello.opaque_extensions.is_empty());
    assert!(edge_profile.quic.hello.opaque_extensions.is_empty());
    assert_eq!(opera_profile.tls.hello.opaque_extensions.len(), 1);
    assert_eq!(opera_profile.tls.hello.opaque_extensions[0].id, 0xca34);
    assert_eq!(
        opera_profile.tls.hello.opaque_extensions,
        opera_profile.quic.hello.opaque_extensions
    );
    assert_eq!(edge_profile.identity.brands[1].name, "Microsoft Edge");
    assert_eq!(opera_profile.identity.brands[1].name, "Opera");
}

#[test]
fn headless_user_agent_is_not_a_headed_agent() {
    assert!(edge::captured_on("macos", "headless")
        .expect("edge")
        .ends_with("Edg/157.0.0.0"));
    assert!(opera::captured_on("macos", "headless")
        .expect("opera")
        .ends_with("OPR/140.0.0.0"));
    assert_eq!(
        edge::captured_on("macos", "headed").expect_err("headed"),
        "not_captured"
    );
    assert_eq!(
        edge::captured_on("windows", "headless").expect_err("windows"),
        "not_captured"
    );
    assert_eq!(
        opera::captured_on("linux", "headed").expect_err("linux"),
        "not_captured"
    );
    assert_eq!(
        opera::captured_on("android", "headless").expect_err("android"),
        "not_captured"
    );
}

#[test]
fn accept_and_preface_match_the_capture() {
    let edge_profile = edge::load().expect("edge");
    let opera_profile = opera::load().expect("opera");
    assert!(!edge_profile
        .http2
        .request(RequestKind::Navigation)
        .expect("nav")
        .accept
        .as_deref()
        .unwrap()
        .contains("image/jxl"));
    assert!(opera_profile
        .http2
        .request(RequestKind::Navigation)
        .expect("nav")
        .accept
        .as_deref()
        .unwrap()
        .contains("image/jxl"));
    assert!(edge_profile
        .http2
        .request(RequestKind::Image)
        .expect("image")
        .accept
        .as_deref()
        .unwrap()
        .starts_with("image/avif"));
    assert!(opera_profile
        .http2
        .request(RequestKind::Image)
        .expect("image")
        .accept
        .as_deref()
        .unwrap()
        .starts_with("image/jxl"));
    assert!(edge_profile
        .http2
        .request(RequestKind::FetchPost)
        .expect("post")
        .header_order
        .iter()
        .any(|name| name == "referer"));
    assert_eq!(
        preface_line(include_str!(
            "../fixtures/edge-157.0.4341.60-h2-preface.hex"
        )),
        connection_preface(
            &edge_profile.http2.settings,
            edge_profile.http2.connection_window_increment
        )
    );
    assert_eq!(
        preface_line(include_str!(
            "../fixtures/opera-140.0.6074.18-h2-preface.hex"
        )),
        connection_preface(
            &opera_profile.http2.settings,
            opera_profile.http2.connection_window_increment
        )
    );
}

#[test]
fn tcp_fixtures_carry_the_profile_opaque_set() {
    for text in [
        include_str!("../fixtures/edge-157.0.4341.60-tcp-sni.hex"),
        include_str!("../fixtures/edge-157.0.4341.60-tcp-ip.hex"),
        include_str!("../fixtures/edge-157.0.4341.60-tcp-resume.hex"),
    ] {
        assert!(opaque_pairs(text).iter().all(Vec::is_empty));
    }
    let opera_sets = opaque_pairs(include_str!("../fixtures/opera-140.0.6074.18-tcp-sni.hex"));
    assert!(opera_sets
        .iter()
        .all(|set| set.len() == 1 && set[0].0 == 0xca34));
    let positions = ca34_positions(include_str!("../fixtures/opera-140.0.6074.18-tcp-sni.hex"));
    assert!(positions.len() >= 2);
}

#[test]
fn v11_required_fields_refuse_a_gap() {
    assert_eq!(edge::required_stack_patches().len(), 3);
    assert_eq!(
        opera::required_stack_patches(),
        edge::required_stack_patches()
    );
    let dropped_tail = edge::PROFILE_TOML.replace("extra_tail = []\n", "");
    assert!(parse(&dropped_tail).is_err());
    let dropped_groups = opera::PROFILE_TOML.replace("advertise_only_groups = []\n", "");
    assert!(parse(&dropped_groups).is_err());
    let flipped = edge::PROFILE_TOML.replacen(
        "x25519_shared_with_hybrid = false",
        "x25519_shared_with_hybrid = true",
        1,
    );
    assert!(parse(&flipped).is_err());
    let dropped = edge::PROFILE_TOML.replacen("x25519_shared_with_hybrid = false\n", "", 2);
    assert!(parse(&dropped).is_err());
    let comment = edge::PROFILE_TOML.replacen('\n', "\n# comment-only\n", 1);
    assert_eq!(parse(&comment).unwrap(), edge::load().unwrap());
    assert_ne!(profile_content_id(&comment).unwrap(), EDGE_ID);
}

#[test]
fn originoip_and_the_unassigned_extension_are_refused() {
    let orig = edge::PROFILE_TOML.replace(
        "google_connection_options = \"ORIG\"",
        "google_connection_options = \"ORIGNOIP\"",
    );
    assert!(parse(&orig).is_err());
    let opaque = edge::PROFILE_TOML.replacen(
        "opaque_extensions = []",
        "opaque_extensions = [{ id = 0x12e0, body = \"0000\" }]",
        1,
    );
    assert!(parse(&opaque).is_err());
}

fn preface_line(text: &str) -> Vec<u8> {
    let line = text
        .lines()
        .rev()
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .expect("preface");
    decode_hex(line).expect("hex")
}

fn records(text: &str) -> Vec<Vec<u8>> {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| decode_hex(line).expect("hex"))
        .collect()
}

fn opaque_pairs(text: &str) -> Vec<Vec<(u16, Vec<u8>)>> {
    records(text)
        .into_iter()
        .map(|record| {
            record_extensions(&record)
                .expect("extensions")
                .into_iter()
                .filter(|(id, _)| *id == 0x12e0 || *id == 0xca34)
                .collect()
        })
        .collect()
}

fn ca34_positions(text: &str) -> BTreeSet<usize> {
    records(text)
        .into_iter()
        .map(|record| {
            record_extensions(&record)
                .expect("extensions")
                .iter()
                .position(|(id, _)| *id == 0xca34)
                .expect("0xca34")
        })
        .collect()
}
