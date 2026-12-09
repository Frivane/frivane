use aegis_browser_profile::preface;

#[allow(dead_code, clippy::duplicate_mod)]
#[path = "src/lib.rs"]
mod profile;

fn main() {
    println!("cargo:rerun-if-changed=src/lib.rs");
    println!("cargo:rerun-if-changed=src/attestation.rs");
    println!("cargo:rerun-if-changed=src/catalog.rs");
    println!("cargo:rerun-if-changed=src/id.rs");
    let mut entries = Vec::new();
    for (name, embedded_text, fixture_name, embedded_fixture) in profile::EMBEDDED_PROFILES {
        println!("cargo:rerun-if-changed={name}");
        println!("cargo:rerun-if-changed={fixture_name}");
        let text = std::fs::read_to_string(name).expect("read chrome profile");
        let fixture = std::fs::read_to_string(fixture_name).expect("read chrome H2 fixture");
        assert_eq!(&text, embedded_text, "embedded Chrome profile changed");
        assert_eq!(
            &fixture, embedded_fixture,
            "embedded Chrome H2 fixture changed"
        );
        validate_entry(&text, &fixture);
        entries.push((text, fixture));
    }
    let borrowed = entries
        .iter()
        .map(|(text, fixture)| (text.as_str(), fixture.as_str()))
        .collect::<Vec<_>>();
    // No second profile may ship from source-only candidate bytes. A future
    // release must provide separately reviewed exact H3/D6 receipt bytes and
    // a pinned independent reviewer key. This build supplies neither.
    profile::parse_release_catalog(&borrowed, &[])
        .expect("embedded browser release catalog failed validation");
    let legacy_id = profile::browser_profile_content_id(borrowed[0].0)
        .expect("legacy Chrome catalog entry failed validation");
    assert_eq!(
        legacy_id,
        profile::LEGACY_CHROME_PROFILE_ID,
        "legacy no-ID browser profile changed"
    );
}

fn validate_entry(text: &str, fixture_hex: &str) {
    let value: toml::Value = toml::from_str(text).expect("chrome profile toml");
    let table = value.as_table().expect("chrome profile table");
    for key in [
        "schema",
        "measured_chrome",
        "measured_on",
        "user_agent",
        "tls",
        "quic",
        "http2",
    ] {
        assert!(table.contains_key(key), "chrome profile missing {key}");
    }
    assert_eq!(table["schema"].as_integer(), Some(1), "schema must be 1");
    let http2 = table["http2"].as_table().expect("http2 table");
    let window = u32::try_from(
        http2["connection_window_increment"]
            .as_integer()
            .expect("connection window"),
    )
    .expect("connection window fits u32");
    let settings = http2["settings"]
        .as_array()
        .expect("http2 settings")
        .iter()
        .map(|item| {
            let item = item.as_table().expect("setting");
            let id = u16::try_from(item["id"].as_integer().expect("setting id"))
                .expect("setting id fits u16");
            let value = u32::try_from(item["value"].as_integer().expect("setting value"))
                .expect("setting value fits u32");
            (id, value)
        })
        .collect::<Vec<_>>();
    assert!(!settings.is_empty(), "http2 settings are empty");
    let encoded = preface::connection_preface(&settings, window);
    let fixture = decode_hex(fixture_hex.trim());
    assert_eq!(
        encoded, fixture,
        "HTTP/2 preface fixture does not match its Chrome profile"
    );
    let tls = table["tls"].as_table().expect("tls table");
    let quic = table["quic"].as_table().expect("quic table");
    assert!(tls["grease"].as_bool().is_some());
    assert!(quic["grease"].as_bool().is_some());
    assert!(!quic["ocsp_stapling"].as_bool().expect("quic ocsp flag"));
    assert!(!quic["signed_cert_timestamps"]
        .as_bool()
        .expect("quic sct flag"));
    // Names, GREASE signature algorithms and unknown fields fail here, before
    // the library's first call to chrome_stable().
    let parsed =
        aegis_family_chromium::chrome::ChromeProfile::parse_with_fixture(text, fixture_hex)
            .expect("chrome profile failed validation");
    assert!(
        parsed.quic.transport.has_complete_recipe(),
        "embedded Chrome profile lacks complete QUIC recipe"
    );
}

fn decode_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
        .collect()
}
