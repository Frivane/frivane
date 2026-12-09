//! The checked-in profile validates, its ID is anchored, and each Safari
//! family rule refuses a profile that breaks it.
use aegis_browser_profile::{parse_profile, FamilyRules};
use aegis_family_safari::{SafariRules, PROFILES, SAFARI_26_3_1_TOML};
use sha2::{Digest, Sha256};

/// Anchor of the checked-in TOML (`safari-<version>-<sha256 of the bytes>`).
/// A byte change in the TOML changes the ID and must update this line in the
/// same reviewed commit.
const SAFARI_26_3_1_ID: &str =
    "safari-26.3.1-afdde8a57d3ae18514de7603b0e3ddb7e0fff18e408318cb3e3962f7e907a9d0";

fn id_of(text: &str) -> String {
    let digest: String = Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("safari-26.3.1-{digest}")
}

#[test]
fn checked_in_profile_validates_and_is_anchored() {
    let profile = parse_profile(SAFARI_26_3_1_TOML).expect("parses");
    SafariRules::validate(&profile).expect("Safari rules accept it");
    assert_eq!(profile.version, "26.3.1");
    assert_eq!(profile.schema, 2);
    assert!(profile.identity.user_agents.is_empty());
    assert!(profile
        .not_captured
        .iter()
        .any(|f| f == "safari_user_agent"));
    assert_eq!(id_of(SAFARI_26_3_1_TOML), SAFARI_26_3_1_ID);
    assert_eq!(PROFILES.len(), 1);
    assert_eq!(PROFILES[0].1, SAFARI_26_3_1_TOML);
}

#[test]
fn any_byte_change_changes_the_id() {
    let changed = format!("{SAFARI_26_3_1_TOML}\n# comment\n");
    assert_ne!(id_of(&changed), SAFARI_26_3_1_ID);
}

/// Replace the first occurrence of `from` (which must exist), then parse and
/// apply the Safari rules.
fn refused(from: &str, to: &str) -> bool {
    assert!(SAFARI_26_3_1_TOML.contains(from), "fixture text {from:?}");
    let text = SAFARI_26_3_1_TOML.replacen(from, to, 1);
    match parse_profile(&text) {
        Ok(profile) => SafariRules::validate(&profile).is_err(),
        Err(_) => true,
    }
}

#[test]
fn family_rules_refuse_broken_profiles() {
    let cases: &[(&str, &str)] = &[
        ("starts = [0, 4, 5]", "starts = [1, 4, 5]"),
        (
            r#"extension_order = "stack_default""#,
            r#"extension_order = "permute""#,
        ),
        ("session_ticket = false", "session_ticket = true"),
        (r#"ech_grease = "off""#, r#"ech_grease = "stack_default""#),
        ("signature_algorithm = false", "signature_algorithm = true"),
        (
            r#"{ name = "DES-CBC3-SHA", support = "advertise_only" }"#,
            r#"{ name = "DES-CBC3-SHA", support = "negotiable" }"#,
        ),
        (
            r#"{ name = "AES128-SHA", support = "negotiable" }"#,
            r#"{ name = "AES128-SHA", support = "advertise_only" }"#,
        ),
        ("0x0805, 0x0805, 0x0501", "0x0805, 0x0807, 0x0501"),
        (
            "x25519_shared_with_hybrid = false",
            "x25519_shared_with_hybrid = true",
        ),
        (
            r#"cert_compression = ["zlib"]"#,
            r#"cert_compression = ["brotli"]"#,
        ),
        ("[3, 100], [9, 1]", "[3, 100]"),
        (
            r#"["method", "scheme", "path", "authority"]"#,
            r#"["method", "authority", "scheme", "path"]"#,
        ),
        ("first_stream_id = 1", "first_stream_id = 3"),
        (
            r#"order = { rotate_among = { ids = ["#,
            r#"order = "shuffle"
unused = { rotate_among = { ids = ["#,
        ),
        (r#"body = "07""#, r#"body = "08""#),
        (
            r#"initial_max_streams_bidi = "absent""#,
            "initial_max_streams_bidi = { value = 100 }",
        ),
        ("datagram_size = 1200", "datagram_size = 1250"),
        (
            r#"crypto_layout = "in_order""#,
            r#"crypto_layout = "chromium_chaos""#,
        ),
        (
            "first_packet_number = { fixed = 0 }",
            "first_packet_number = { fixed = 1 }",
        ),
        (
            "brands = []",
            r#"brands = [{ name = "Safari", version = "26" }]"#,
        ),
        (
            "user_agents = []",
            r#"user_agents = [{ os = "windows", value = "x" }]"#,
        ),
        ("schema = 2", "schema = 2\nextra_key = 1"),
    ];
    for (from, to) in cases {
        assert!(refused(from, to), "{from} -> {to} must be refused");
    }
}
