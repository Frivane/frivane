//! The phone accepts the profile the own-server core actually returns.
//!
//! The bytes come from `aegis_provision::profile_bytes`. A handwritten
//! bundle.json is not a substitute: that function is what the installer puts
//! in the invitation.

use aegis_client::device_bundle_profile::validate_profile;
use aegis_client::device_invite::InvitePackage;
use aegis_provision::{profile_bytes, Carriers, Lang, ProductMode, ProfileOffer};

fn signing_ca() -> String {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    params.self_signed(&key).unwrap().pem()
}

fn core_profile(mode: ProductMode) -> Vec<u8> {
    // What a new own server offers today: enrolled QUIC first, direct H2 on
    // TCP as its fallback.
    profile_with(mode, ProfileOffer::current(Carriers::Quic))
}

/// The shape of a server installed before QUIC and the macOS packet section.
fn older_profile(mode: ProductMode) -> Vec<u8> {
    let offer = ProfileOffer {
        carriers: Carriers::TcpOnly,
        macos_packet: false,
    };
    profile_with(mode, offer)
}

fn profile_with(mode: ProductMode, offer: ProfileOffer) -> Vec<u8> {
    let address = "10.97.0.1".parse().unwrap();
    profile_bytes(mode, address, 443, 9445, 22, offer, Lang::En).unwrap()
}

#[test]
fn android_admits_the_core_v4_profile_and_still_parses_v3() {
    let wide = core_profile(ProductMode::FullWideTun);
    let parsed = validate_profile(&wide).unwrap();
    assert_eq!(parsed.schema, "aegis_device_bundle_v4");
    assert_eq!(parsed.relay_server, "10.97.0.1:443");
    let ca = signing_ca();
    let token = "ab".repeat(32);
    let package = InvitePackage::package_from_profile(
        "own-phone",
        wide.clone(),
        ca.clone().into_bytes(),
        &token,
    )
    .expect("core v4 profile");
    let admitted = InvitePackage::parse(&package).unwrap();
    assert_eq!(admitted.device_id(), "own-phone");
    assert_eq!(admitted.public_files()[0], wide);

    let older = older_profile(ProductMode::FullWideTun);
    assert_eq!(
        validate_profile(&older).unwrap().schema,
        "aegis_device_bundle_v4"
    );
    let mut legacy: serde_json::Value = serde_json::from_slice(&older).unwrap();
    legacy["schema"] = serde_json::json!("aegis_device_bundle_v3");
    legacy.as_object_mut().unwrap().remove("relay_endpoints");
    let legacy_bytes = serde_json::to_vec(&legacy).unwrap();
    assert_eq!(
        validate_profile(&legacy_bytes).unwrap().schema,
        "aegis_device_bundle_v3"
    );
    InvitePackage::package_from_profile("own-phone", legacy_bytes, ca.into_bytes(), &token)
        .expect("already issued v3 invitation");

    let socks = core_profile(ProductMode::SocksOnly);
    assert_eq!(
        validate_profile(&socks).unwrap().schema,
        "aegis_device_bundle_v4"
    );
    assert!(
        InvitePackage::package_from_profile("own-phone", socks, signing_ca().into_bytes(), &token)
            .is_err(),
        "socks-only stays outside the phone tunnel"
    );
}
