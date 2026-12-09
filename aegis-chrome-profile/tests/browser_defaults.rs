use aegis_chrome_profile::{active_browser_profile_id, profile_for_selection, BrowserProfileId};

const CHROME_ANCHOR: &str =
    "chrome-157.0.8103.38-65346153a95738beffbae2032c42ee63c7c316e8c6df85cf3021a08ed914c9f9";

#[test]
fn no_selection_keeps_the_chrome_anchor() {
    assert_eq!(active_browser_profile_id(), CHROME_ANCHOR);
    assert_eq!(
        profile_for_selection(None).unwrap().measured_chrome,
        "157.0.8103.38"
    );
    assert_eq!(
        profile_for_selection(Some(CHROME_ANCHOR)).unwrap(),
        profile_for_selection(None).unwrap()
    );
}

#[test]
fn unqualified_family_ids_are_refused_without_a_chrome_fallback() {
    for id in [
        "edge-157.0.4341.60-93052c5abc148b19e23a68733f1538ae9333b58ee2c1bbea80d7b381145e3b66",
        "opera-140.0.6074.18-6364cb7f56754b64cd75676cff15bb949b875e6521ede52486e99b55e54aeaf9",
        "firefox-160.0-844501e72efdd772ed41dd52fa65f2694b2b669bee71e9ae30611cadb59a9f84",
        "safari-26.3.1-afdde8a57d3ae18514de7603b0e3ddb7e0fff18e408318cb3e3962f7e907a9d0",
    ] {
        assert!(BrowserProfileId::parse(id).is_none(), "{id}");
        assert!(profile_for_selection(Some(id)).is_err(), "{id}");
    }
}
