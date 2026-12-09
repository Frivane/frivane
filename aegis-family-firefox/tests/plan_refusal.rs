#![cfg(feature = "browser-family-firefox")]
use aegis_browser_profile::{parse_profile, CipherSupport, FamilyRules, Transport};
use aegis_family_firefox::{
    apply::AppliedTls, bindings::PreparedContext, FirefoxRules, FIREFOX_160_TOML,
};

#[test]
fn applied_tls_refuses_advertise_only_groups_before_context_for_both_transports() {
    let profile = parse_profile(FIREFOX_160_TOML).unwrap();
    for transport in [Transport::Tcp, Transport::Quic] {
        let plan = FirefoxRules::tls_plan(&profile, transport);
        let alpn = plan
            .hello
            .alpn
            .iter()
            .map(|name| name.as_bytes().to_vec())
            .collect::<Vec<_>>();
        PreparedContext::new(AppliedTls::new(plan.clone()).unwrap(), &alpn).unwrap();
        for group in ["ffdhe2048", "X25519"] {
            let mut changed = plan.clone();
            changed.hello.advertise_only_groups.push(group.into());
            assert_eq!(
                AppliedTls::new(changed).unwrap_err(),
                "linked TLS stack cannot apply advertise-only groups"
            );
        }
    }
}

#[test]
fn applied_tls_refuses_advertise_only_cipher_at_every_position_before_context() {
    let profile = parse_profile(FIREFOX_160_TOML).unwrap();
    let plan = FirefoxRules::tls_plan(&profile, Transport::Tcp);
    for at in 0..plan.hello.tls12_ciphers.len() {
        let mut changed = plan.clone();
        changed.hello.tls12_ciphers[at].support = CipherSupport::AdvertiseOnly;
        assert_eq!(
            AppliedTls::new(changed).unwrap_err(),
            "linked TLS stack cannot apply advertise-only cipher policy"
        );
    }
}
