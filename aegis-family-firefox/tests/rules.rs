//! Family rules over the two measured profiles and refused mutations.
//! `parse_profile` is the schema-2 parser of `aegis-browser-profile`
//! (interface v1.1; requested name).

use aegis_browser_profile::{
    parse_profile, ClientOs, FamilyRules, IdentityError, IdentityValue, OsAdmission, PseudoHeader,
    RequestKind, Transport,
};
use aegis_family_firefox::{
    FirefoxRules, FIREFOX_160_TOML, FIREFOX_ESR_153_TOML, OFFERED_PROFILES, PATCH_PREFIX,
};
use sha2::{Digest, Sha256};

/// Catalog IDs (`firefox-<version>-<sha256 of the TOML bytes>`) after the
/// v1.1b migration of 2026-11-18. They replace `firefox-160.0-6dac5136…` and
/// `firefox-153.7.0-30c0c4d6…` (interface v1 bytes) and the short-lived
/// v1.1 IDs `firefox-160.0-7cd856ff…` and `firefox-153.7.0-fb268949…`.
const FIREFOX_160_ID: &str =
    "firefox-160.0-844501e72efdd772ed41dd52fa65f2694b2b669bee71e9ae30611cadb59a9f84";
const FIREFOX_ESR_153_ID: &str =
    "firefox-153.7.0-e69e68150bc248196cbd6438941909f0279d883f8334d37aa10d817873fb5aa8";

fn validated(text: &str) -> aegis_browser_profile::BrowserProfile {
    let profile = parse_profile(text).expect("profile parses");
    FirefoxRules::validate(&profile).expect("profile passes the Firefox rules");
    profile
}

fn refused(text: &str) -> bool {
    match parse_profile(text) {
        Ok(profile) => FirefoxRules::validate(&profile).is_err(),
        Err(_) => true,
    }
}

#[test]
fn release_validates_and_esr_stays_deferred() {
    validated(FIREFOX_160_TOML);
    let error = parse_profile(FIREFOX_ESR_153_TOML).expect_err("ESR groups remain deferred");
    assert!(error.to_string().contains("unknown group ffdhe2048"));
    assert_eq!(OFFERED_PROFILES.len(), 1);
    assert_eq!(OFFERED_PROFILES[0].1, FIREFOX_160_TOML);
}

#[test]
fn mutations_that_contradict_the_captures_are_refused() {
    let cases = [
        (
            "signature_algorithm = false, quic_transport_param = false }",
            "signature_algorithm = true, quic_transport_param = false }",
        ),
        (
            r#"key_shares = ["X25519MLKEM768", "X25519", "P-256"]"#,
            r#"key_shares = ["X25519MLKEM768", "X25519"]"#,
        ),
        (
            "x25519_shared_with_hybrid = true",
            "x25519_shared_with_hybrid = false",
        ),
        (
            r#"pseudo_header_order = ["method", "path", "authority", "scheme"]"#,
            r#"pseudo_header_order = ["method", "authority", "scheme", "path"]"#,
        ),
        ("first_stream_id = 3", "first_stream_id = 1"),
        ("record_size_limit = 16385", "record_size_limit = 16384"),
        ("datagram_size = 1252", "datagram_size = 1250"),
        ("scid_len = 3", "scid_len = 0"),
        (r#"order = "fixed""#, r#"order = "shuffle""#),
        (
            r#"aead = "random_per_connection""#,
            r#"aead = "aes128_gcm""#,
        ),
        ("stream_window_increment = 12451840\n", ""),
        (
            "extra_tail = []",
            "extra_tail = [{ id = 0xff080808, body = \"07\" }]",
        ),
    ];
    for (from, to) in cases {
        assert!(
            FIREFOX_160_TOML.contains(from),
            "fixture text drifted: {from}"
        );
        let mutated = FIREFOX_160_TOML.replacen(from, to, 1);
        assert!(refused(&mutated), "mutation accepted: {from} -> {to}");
    }
}

#[test]
fn plans_follow_the_profile() {
    let p = validated(FIREFOX_160_TOML);
    let tcp = FirefoxRules::tls_plan(&p, Transport::Tcp);
    assert_eq!(tcp.hello.alpn, ["h2", "http/1.1"]);
    assert_eq!(tcp.carrier_alpn_h2, ["h2"]);
    let quic = FirefoxRules::tls_plan(&p, Transport::Quic);
    assert_eq!(quic.hello.alpn, ["h3"]);
    assert!(quic.carrier_alpn_h2.is_empty());
    let nav = FirefoxRules::h2_plan(&p, RequestKind::Navigation);
    assert_eq!(nav.priority.as_ref().map(|x| x.weight), Some(41));
    assert_eq!(nav.stream_window_increment, Some(12451840));
    assert_eq!(
        nav.pseudo_header_order,
        [
            PseudoHeader::Method,
            PseudoHeader::Path,
            PseudoHeader::Authority,
            PseudoHeader::Scheme
        ]
    );
    let post = FirefoxRules::h2_plan(&p, RequestKind::FetchPost);
    assert_eq!(post.priority.as_ref().map(|x| x.weight), Some(21));
    let connect = FirefoxRules::h2_plan(&p, RequestKind::Connect);
    assert!(connect.header_order.is_empty() && connect.priority.is_none());
    let q = FirefoxRules::quic_plan(&p);
    assert_eq!(q.initial.datagram_size, 1252);
    assert_eq!(q.transport.initial_max_data, 25165824);
}

/// The only UA was captured headless: no window identity until a headed
/// capture (v1.1b). With a headed UA the identity is the measured one.
#[test]
fn identity_is_measured_only() {
    let p = validated(FIREFOX_160_TOML);
    for kind in [RequestKind::Navigation, RequestKind::FetchPost] {
        let error = FirefoxRules::identity(&p, ClientOs::Macos, kind).unwrap_err();
        assert!(matches!(
            error,
            IdentityError::NotCaptured {
                os: ClientOs::Macos,
                field: "headed_user_agent"
            }
        ));
    }
    let headed =
        validated(&FIREFOX_160_TOML.replacen("form = \"headless\"", "form = \"headed\"", 1));
    let nav = FirefoxRules::identity(&headed, ClientOs::Macos, RequestKind::Navigation).unwrap();
    assert_eq!(
        nav.user_agent,
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:160.0) Gecko/20100101 Firefox/160.0"
    );
    assert_eq!(
        nav.accept.as_deref(),
        Some("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
    );
    assert_eq!(nav.accept_language.as_deref(), Some("en-US,en;q=0.9"));
    assert!(
        nav.extra_headers
            .iter()
            .any(|(k, v)| k == "te"
                && matches!(v, IdentityValue::Fixed(value) if value == "trailers"))
    );
    assert!(nav
        .extra_headers
        .iter()
        .all(|(k, _)| !k.starts_with("sec-ch-ua")));
    let post = FirefoxRules::identity(&headed, ClientOs::Macos, RequestKind::FetchPost).unwrap();
    assert_eq!(post.accept.as_deref(), Some("*/*"));
    for name in ["origin", "referer"] {
        assert!(post
            .extra_headers
            .iter()
            .any(|(k, v)| k == name && matches!(v, IdentityValue::FromRequest)));
    }
    let image = FirefoxRules::identity(&headed, ClientOs::Macos, RequestKind::Image).unwrap_err();
    assert!(matches!(
        image,
        IdentityError::NotCaptured {
            field: "image_request_shape",
            ..
        }
    ));
    for os in [ClientOs::Windows, ClientOs::Linux] {
        assert_eq!(FirefoxRules::allowed_on(os), OsAdmission::Pending);
        let error = FirefoxRules::identity(&headed, os, RequestKind::Navigation).unwrap_err();
        assert!(
            matches!(error, IdentityError::NotCaptured { os: o, .. } if o == os),
            "UA not measured on {os:?}"
        );
    }
    for os in [ClientOs::Android, ClientOs::Ios] {
        assert_eq!(FirefoxRules::allowed_on(os), OsAdmission::Refused);
        let error = FirefoxRules::identity(&headed, os, RequestKind::FetchPost).unwrap_err();
        assert!(matches!(error, IdentityError::Incoherent(_)));
    }
}

/// Every plan names its fork capabilities with the v1.1b registry IDs.
#[test]
fn plans_require_fork_capabilities() {
    let p = validated(FIREFOX_160_TOML);
    let lists = [
        FirefoxRules::tls_plan(&p, Transport::Tcp).required_stack_patches,
        FirefoxRules::tls_plan(&p, Transport::Quic).required_stack_patches,
        FirefoxRules::quic_plan(&p).required_stack_patches,
        FirefoxRules::h2_plan(&p, RequestKind::Navigation).required_stack_patches,
    ];
    for list in &lists {
        assert!(!list.is_empty());
        assert!(list.iter().all(|name| name.starts_with(PATCH_PREFIX)));
    }
    let id = |name: &str| format!("{PATCH_PREFIX}{name}");
    for name in [
        "aws-lc/ech-grease-params",
        "aws-lc/delegated-credentials",
        "aws-lc/extension-order",
        "aws-lc/key-share-groups",
    ] {
        assert!(lists[0].contains(&id(name)) && lists[1].contains(&id(name)));
    }
    assert!(lists[2].contains(&id("quinn-proto/firefox-initial")));
    for name in [
        "h2/pseudo-header-order",
        "h2/first-stream-id",
        "h2/request-priority",
        "h2/stream-window-update",
    ] {
        assert!(lists[3].contains(&id(name)));
    }
    assert_eq!(
        FirefoxRules::h2_plan(&p, RequestKind::Connect).first_stream_id,
        3
    );
}

#[test]
fn profile_ids_are_the_recorded_ones() {
    let id = |version: &str, text: &str| {
        let digest = Sha256::digest(text.as_bytes());
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("firefox-{version}-{hex}")
    };
    assert_eq!(id("160.0", FIREFOX_160_TOML), FIREFOX_160_ID);
    assert_eq!(id("153.7.0", FIREFOX_ESR_153_TOML), FIREFOX_ESR_153_ID);
}
