//! M0 reference tests for the browser-profile move (browsers line, 2026-11-17).
//!
//! These pin the observable behavior of the current Chrome catalog before any
//! code moves: the catalog identity, the full parsed profile (including the
//! legacy Chrome 157 QUIC recipe that only the exact checked-in bytes get),
//! the HTTP/2 connection preface and the selection results. Every later move
//! commit must keep this file and its golden text unchanged.
//!
//! `AEGIS_M0_BLESS=1` rewrites the golden text from the current code. Use it
//! only on the commit that introduces this file, never during a move.

use aegis_chrome_profile::{
    active_browser_profile_id, browser_profile_content_id, chrome_stable, profile_for_selection,
    user_agent, BrowserProfileId,
};

const ANCHOR: &str =
    "chrome-157.0.8103.38-65346153a95738beffbae2032c42ee63c7c316e8c6df85cf3021a08ed914c9f9";
const STABLE_TEXT: &str = include_str!("../chrome-stable.toml");
const STABLE_H2_FIXTURE: &str = include_str!("../fixtures/h2-connection-preface.hex");
const GOLDEN: &str = include_str!("golden/m0-chrome-profile.txt");
const GOLDEN_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/golden/m0-chrome-profile.txt"
);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn check_golden(actual: &str) {
    if std::env::var_os("AEGIS_M0_BLESS").is_some() {
        std::fs::write(GOLDEN_PATH, actual).expect("write M0 golden");
        return;
    }
    assert_eq!(actual, GOLDEN, "M0 Chrome profile golden changed");
}

fn snapshot() -> String {
    let profile = chrome_stable();
    let mut out = String::new();
    out.push_str(&format!("active_id {}\n", active_browser_profile_id()));
    out.push_str(&format!(
        "content_id {}\n",
        browser_profile_content_id(STABLE_TEXT).expect("stable content id")
    ));
    out.push_str(&format!("host_user_agent_is_catalog {}\n", {
        let ua = user_agent();
        ua == profile.user_agent.windows
            || ua == profile.user_agent.macos
            || ua == profile.user_agent.linux
    }));
    out.push_str(&format!("h2_preface {}\n", hex(&profile.http2_preface())));
    out.push_str(&format!(
        "tls13_cipher_string {}\n",
        profile.tls.tls13_cipher_string()
    ));
    out.push_str(&format!(
        "tls12_cipher_string {}\n",
        profile.tls.tls12_cipher_string()
    ));
    out.push_str(&format!(
        "tls_groups_string {}\n",
        profile.tls.groups_string()
    ));
    out.push_str(&format!(
        "quic_tls13_cipher_string {}\n",
        profile.quic.tls13_cipher_string()
    ));
    out.push_str(&format!(
        "quic_groups_string {}\n",
        profile.quic.groups_string()
    ));
    out.push_str(&format!("quic_alpn_wire {:?}\n", profile.quic.alpn_wire()));
    out.push_str(&format!(
        "carrier_http11 {:?}\ncarrier_h2 {:?}\n",
        profile.tls.carrier_http11_offer(),
        profile.tls.carrier_h2_offer()
    ));
    out.push_str(&format!(
        "quic_complete_recipe {}\n",
        profile.quic.transport.has_complete_recipe()
    ));
    out.push_str(&format!("profile {profile:#?}\n"));
    out
}

#[test]
fn m0_catalog_identity_is_the_chrome_157_anchor() {
    assert_eq!(active_browser_profile_id(), ANCHOR);
    assert_eq!(browser_profile_content_id(STABLE_TEXT).unwrap(), ANCHOR);
    assert_eq!(
        BrowserProfileId::parse(ANCHOR).map(|id| id.as_str().to_owned()),
        Some(ANCHOR.to_owned())
    );
    assert!(std::ptr::eq(
        profile_for_selection(None).unwrap(),
        chrome_stable()
    ));
    assert!(std::ptr::eq(
        profile_for_selection(Some(ANCHOR)).unwrap(),
        chrome_stable()
    ));
    for unknown in [
        "chrome-157.0.8103.38-0000000000000000000000000000000000000000000000000000000000000000",
        "edge-157.0.4341.60-65346153a95738beffbae2032c42ee63c7c316e8c6df85cf3021a08ed914c9f9",
        "",
    ] {
        assert!(BrowserProfileId::parse(unknown).is_none());
        assert_eq!(
            profile_for_selection(Some(unknown)).err(),
            Some("unsupported browser profile identity")
        );
    }
    let json = serde_json::to_string(&BrowserProfileId::parse(ANCHOR).unwrap()).unwrap();
    assert_eq!(json, format!("\"{ANCHOR}\""));
    assert!(serde_json::from_str::<BrowserProfileId>("\"chrome-1.2.3.4-00\"").is_err());
}

#[test]
fn m0_h2_preface_is_the_checked_in_fixture() {
    assert_eq!(
        hex(&chrome_stable().http2_preface()),
        STABLE_H2_FIXTURE.trim()
    );
}

#[test]
fn m0_parsed_profile_matches_the_golden_text() {
    check_golden(&snapshot());
}
