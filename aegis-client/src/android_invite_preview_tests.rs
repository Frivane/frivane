//! An invitation link from outside the app is shown before it is used.

use super::*;
use crate::android_import;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};

const TOKEN: &str = "abababababababababababababababababababababababababababababababab";
const DEVICE: &str = "own-phone-7";

fn ca() -> String {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params.self_signed(&key).unwrap().pem()
}

fn profile() -> Vec<u8> {
    let name = "relay.own.aegis.invalid";
    serde_json::to_vec(&json!({
        "enrollment": {
            "authority_server": "10.97.0.1:9445",
            "automatic_renewal": true,
            "inner_server_name": "enroll.own.aegis.invalid",
            "outer_server_name": name,
            "protocol": "aegis-enrollment-v1",
            "renewal_policy": "same-key-v1"
        },
        "inner_server_name": "inner.own.aegis.invalid",
        "outer_server_name": name,
        "product_mode": "full-wide-tun",
        "relay_endpoints": [{"server": "10.97.0.1:443", "server_name": name}],
        "relay_server": "10.97.0.1:443",
        "schema": "aegis_device_bundle_v4",
        "udp": true
    }))
    .unwrap()
}

fn link(ca: &str) -> Vec<u8> {
    let package =
        InvitePackage::package_from_profile(DEVICE, profile(), ca.as_bytes().to_vec(), TOKEN)
            .unwrap();
    let mut link = String::from("aegis-invite:");
    for byte in package {
        link.push_str(&format!("%{byte:02X}"));
    }
    link.into_bytes()
}

#[test]
fn the_user_sees_the_name_and_the_fingerprint_of_the_servers_ca() {
    let ca = ca();
    let shown = preview(&link(&ca)).unwrap();
    assert_eq!(shown.server, "relay.own.aegis.invalid");
    let der = CertificateDer::from_pem_slice(ca.as_bytes()).unwrap();
    assert_eq!(
        shown.fingerprint.replace(' ', "").to_lowercase(),
        hex::encode(Sha256::digest(der.as_ref()))
    );
    // Every own server has the same name: the fingerprint tells them apart.
    let other = preview(&link(&self::ca())).unwrap();
    assert_eq!(other.server, shown.server);
    assert_ne!(other.fingerprint, shown.fingerprint);
}

#[test]
fn neither_the_token_nor_an_address_nor_the_device_id_is_returned() {
    let shown = preview(&link(&ca())).unwrap();
    for text in [shown.json(), format!("{shown:?}")] {
        for secret in [TOKEN, DEVICE, "10.97.0.1", "9445", "CERTIFICATE"] {
            assert!(!text.contains(secret), "{secret}");
        }
    }
}

#[test]
fn a_second_ca_behind_a_known_one_changes_the_fingerprint() {
    let known = ca();
    let both = format!("{known}{}", ca());
    assert_ne!(
        fingerprint(known.as_bytes()).unwrap(),
        fingerprint(both.as_bytes()).unwrap()
    );
}

#[test]
fn only_an_invitation_link_is_read() {
    let ca = ca();
    let package =
        InvitePackage::package_from_profile(DEVICE, profile(), ca.as_bytes().to_vec(), TOKEN)
            .unwrap();
    // The package itself is what a file holds; an intent may not bring one.
    for bytes in [
        package.as_slice(),
        b"content://provider/invite",
        b"file:///data/invite",
        b"https://example.invalid/invite",
        b"aegis://other?p=x",
    ] {
        assert_eq!(preview(bytes), Err("invite_link_refused"));
    }
    assert_eq!(
        preview(b"aegis-invite:https://example.invalid/x"),
        Err("invite_link_fetch_refused")
    );
    assert_eq!(preview(b"aegis-invite:%7B%7D"), Err("invite_not_canonical"));
}

/// Showing an invitation is not using it: nothing is enrolled, nothing is
/// written and nothing that an interrupted setup left is removed.
#[test]
fn a_preview_changes_nothing_on_the_phone() {
    let _serial = android_import::race_tests::serial();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let left = root.join("invitation");
    std::fs::write(&left, b"pending").unwrap();
    for bytes in [link(&ca()), b"not a link".to_vec()] {
        let shown = android_import::preview(&bytes, root, |shown| shown);
        assert_eq!(shown.is_ok(), bytes.starts_with(b"aegis-invite:"));
    }
    assert_eq!(std::fs::read_dir(root).unwrap().count(), 1);
    assert_eq!(std::fs::read(&left).unwrap(), b"pending");
    assert!(!android_import::identity_present(root));
}

#[test]
fn an_enrolled_phone_does_not_ask() {
    let _serial = android_import::race_tests::serial();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for (folder, name) in [("bundle", "bundle.json"), ("identity", "device.pem")] {
        std::fs::create_dir(root.join(folder)).unwrap();
        std::fs::write(root.join(folder).join(name), b"present").unwrap();
    }
    let shown = android_import::preview(&link(&ca()), root, |shown| shown);
    assert_eq!(shown, Err("already_enrolled"));
}
