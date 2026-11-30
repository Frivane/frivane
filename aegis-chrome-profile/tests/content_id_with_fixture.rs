use aegis_chrome_profile::{
    active_browser_profile_id, browser_profile_content_id, browser_profile_content_id_with_fixture,
    BrowserProfileId,
};

const STABLE_TEXT: &str = include_str!("../chrome-stable.toml");
const STABLE_H2_FIXTURE: &str = include_str!("../fixtures/h2-connection-preface.hex");

fn synthetic_future() -> (String, String) {
    // An artificial candidate proves the API without claiming a Chrome capture.
    let text = STABLE_TEXT
        .replace("157.0.8103.38", "999.0.0.0")
        .replace("major = 157", "major = 999")
        .replace("Chrome/157.0.0.0", "Chrome/999.0.0.0")
        .replace(
            "connection_window_increment = 15663105",
            "connection_window_increment = 15663106",
        )
        .replace(
            "max_idle_timeout_ms = 30000",
            concat!(
                "max_idle_timeout_ms = 30000\n",
                "max_datagram_frame_size = 65536\n",
                "version_information = true\n",
                "version_information_grease = true\n",
                "google_connection_options = \"ORIGNOIP\"\n",
                "grease_quic_bit = false\n",
                "source_connection_id_length = 0\n",
                "retain_active_connection_id_limit = false\n",
                "retain_min_ack_delay = false\n",
                "retain_google_initial_rtt = true\n",
                "max_ack_delay_present = false",
            ),
        );
    let mut bytes: Vec<u8> = STABLE_H2_FIXTURE
        .trim()
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("fixture hex"), 16)
                .expect("fixture byte")
        })
        .collect();
    let last = bytes.last_mut().expect("nonempty H2 fixture");
    *last = last.wrapping_add(1);
    let fixture = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    (text, fixture)
}

#[test]
fn explicit_stable_fixture_preserves_existing_signed_identity() {
    let id = browser_profile_content_id_with_fixture(STABLE_TEXT, STABLE_H2_FIXTURE).unwrap();
    assert_eq!(id, browser_profile_content_id(STABLE_TEXT).unwrap());
    assert_eq!(id, active_browser_profile_id());
}

#[test]
fn future_candidate_uses_its_own_h2_fixture_without_catalog_admission() {
    let (text, fixture) = synthetic_future();
    let id = browser_profile_content_id_with_fixture(&text, &fixture).unwrap();
    assert!(id.starts_with("chrome-999.0.0.0-"));
    assert!(BrowserProfileId::parse(&id).is_none());
    assert!(browser_profile_content_id(&text).is_err());
    assert!(browser_profile_content_id_with_fixture(&text, STABLE_H2_FIXTURE).is_err());
}

#[test]
fn future_candidate_refuses_wrong_fixture_and_incomplete_quic_recipe() {
    let (text, fixture) = synthetic_future();
    let wrong_fixture = format!("{}00", fixture);
    assert!(browser_profile_content_id_with_fixture(&text, &wrong_fixture).is_err());
    let malformed_fixture = format!("g{}", &fixture[1..]);
    assert!(browser_profile_content_id_with_fixture(&text, &malformed_fixture).is_err());
    let incomplete = text.replace("source_connection_id_length = 0\n", "");
    assert!(browser_profile_content_id_with_fixture(&incomplete, &fixture).is_err());
}
