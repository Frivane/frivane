use super::*;

#[test]
fn tls_claim_live_online_ech_selection_stays_chrome_not_the_dead_rustls_file() {
    let bundle = tests::fixture();
    let identity = tempfile::tempdir().unwrap();
    let mut profile = v3(bundle.path(), false);
    profile["ech_config_list"] = crate::relay::inline_ech_fixture().into();
    write(bundle.path(), &profile);
    pin_profile(bundle.path(), identity.path()).unwrap();
    let online = OnlineProfile::load(bundle.path(), identity.path()).unwrap();
    assert_eq!(
        online.carrier().tls_backend,
        aegis_core::RelayTlsBackend::ChromeLikeExperimental,
        "real ECH enrollment must not silently select rustls under Chrome policy"
    );
}
