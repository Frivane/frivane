use super::*;

#[test]
fn tls_seam_signed_raw_is_rejected_by_factory_policy() {
    let mut settings = RelaySettings::default();
    assert!(check(&settings, &[]).is_ok());
    settings.browser_profile_id = Some(aegis_chrome_profile::active_browser_profile_id().into());
    assert!(check(&settings, &[]).is_err());
}

#[test]
fn tls_seam_actual_legacy_http11_offer_requires_no_browser_identity() {
    let mut settings = RelaySettings {
        tls_backend: RelayTlsBackend::ChromeLikeExperimental,
        ..Default::default()
    };
    assert!(settings.browser_profile_id.is_none());
    let surface = crate::relay::policy::RelaySessionProfile::default();
    let alpn = crate::relay::surface::checked_legacy_tls_wire_alpn(
        &surface,
        aegis_chrome_profile::chrome_stable(),
        false,
    )
    .unwrap()
    .expect("actual LegacyTls offer");
    assert_eq!(alpn, b"http/1.1");
    let protocols = vec![alpn.to_vec()];
    assert!(check(&settings, &protocols).is_ok());
    assert!(check(&settings, &[b"h2".to_vec()]).is_err());
    assert!(check(&settings, &[b"unrecognized".to_vec()]).is_err());
    settings.browser_profile_id = Some(aegis_chrome_profile::active_browser_profile_id().into());
    assert!(check(&settings, &protocols).is_err());
}
