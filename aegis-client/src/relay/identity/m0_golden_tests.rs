//! M0 reference test for the browser-profile move (browsers line, 2026-11-17).
//!
//! Pins the coherent HTTP identity the Chrome catalog yields today for every
//! client OS: the User-Agent or the refusal, the fetch POST identity headers
//! in insertion order, and the identity riding over browser-class TLS. A move
//! commit must keep the golden text unchanged.
//!
//! `AEGIS_M0_BLESS=1` rewrites the golden text from the current code. Use it
//! only on the commit that introduces this file, never during a move.

use super::*;
use aegis_core::RelayTlsBackend;

const GOLDEN: &str = include_str!("m0-identity.golden.txt");
const GOLDEN_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/relay/identity/m0-identity.golden.txt"
);

fn settings(selected: Option<&str>) -> RelaySettings {
    RelaySettings {
        server: "127.0.0.1:8443".into(),
        server_name: "relay.example.invalid".into(),
        tls_backend: RelayTlsBackend::ChromeLikeExperimental,
        browser_profile_id: selected.map(str::to_owned),
        ..RelaySettings::default()
    }
}

fn render_headers(headers: anyhow::Result<HeaderMap>) -> String {
    match headers {
        Ok(headers) => headers
            .iter()
            .map(|(name, value)| format!("  {name}: {}\n", value.to_str().expect("ascii")))
            .collect(),
        Err(error) => format!("  refused: {error}\n"),
    }
}

#[test]
fn m0_chrome_identity_matches_the_golden_text() {
    let active = aegis_chrome_profile::active_browser_profile_id();
    let mut out = String::new();
    for selected in [Some(active), None] {
        let label = if selected.is_some() {
            "signed"
        } else {
            "unsigned"
        };
        for os in [
            ClientOs::Windows,
            ClientOs::Macos,
            ClientOs::Linux,
            ClientOs::Android,
            ClientOs::Ios,
            ClientOs::Unsupported,
        ] {
            let ua = match user_agent_for_os(selected, os) {
                Ok(ua) => ua.to_owned(),
                Err(error) => format!("refused: {error}"),
            };
            out.push_str(&format!("{label} {os:?} user-agent {ua}\n"));
            out.push_str(&format!("{label} {os:?} post-headers\n"));
            out.push_str(&render_headers(post_headers_for_os(
                &settings(selected),
                os,
            )));
        }
    }
    let identity = browser_coherent_identity(&settings(Some(active)))
        .expect("browser identity")
        .expect("browser-class TLS");
    out.push_str(&format!(
        "host accept={} accept-language={:?} cache-control={:?} ua-is-host={}\n",
        identity.accept_header,
        identity.accept_language_header,
        identity.cache_control_header,
        identity.user_agent == chrome_coherent_user_agent(Some(active)).expect("host UA"),
    ));
    if std::env::var_os("AEGIS_M0_BLESS").is_some() {
        std::fs::write(GOLDEN_PATH, &out).expect("write M0 golden");
        return;
    }
    assert_eq!(out, GOLDEN, "M0 Chrome identity golden changed");
}
