#![cfg(feature = "browser-family-firefox")]
use aegis_browser_profile::{parse_profile, CipherSupport, FamilyRules, Transport};
use aegis_family_firefox::{
    apply::AppliedTls, bindings::PreparedContext, FirefoxRules, FIREFOX_160_TOML,
};

#[test]
fn unsupported_advertise_only_group_must_refuse() {
    let profile = parse_profile(FIREFOX_160_TOML).unwrap();
    let mut plan = FirefoxRules::tls_plan(&profile, Transport::Tcp);
    plan.hello.advertise_only_groups.push("ffdhe2048".into());
    let result = AppliedTls::new(plan).and_then(|p| PreparedContext::new(p, &[b"h2".to_vec()]));
    assert!(
        result.is_err(),
        "unsupported advertise_only_groups was silently accepted"
    );
}

#[test]
fn unsupported_advertise_only_cipher_policy_must_refuse() {
    let profile = parse_profile(FIREFOX_160_TOML).unwrap();
    let mut plan = FirefoxRules::tls_plan(&profile, Transport::Tcp);
    plan.hello.tls12_ciphers[0].support = CipherSupport::AdvertiseOnly;
    let result = AppliedTls::new(plan).and_then(|p| PreparedContext::new(p, &[b"h2".to_vec()]));
    assert!(
        result.is_err(),
        "unsupported advertise-only cipher policy was silently accepted"
    );
}
