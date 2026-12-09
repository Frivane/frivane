use aegis_browser_catalog::{
    active_browser_profile_id, chrome_stable, profile_for_selection, BrowserProfileId,
};
use aegis_family_chromium::{edge, opera};

#[test]
fn unqualified_candidates_never_resolve_or_replace_default_chrome() {
    assert!(std::ptr::eq(
        profile_for_selection(None).unwrap(),
        chrome_stable()
    ));
    assert!(active_browser_profile_id().starts_with("chrome-157.0.8103.38-"));
    for id in [
        edge::profile_id().unwrap(),
        opera::profile_id().unwrap(),
        "unknown".to_owned(),
    ] {
        assert!(BrowserProfileId::parse(&id).is_none());
        assert!(profile_for_selection(Some(&id)).is_err());
        assert_ne!(active_browser_profile_id(), id);
    }
}
