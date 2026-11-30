//! Isolate release-gate refusal from product-key refusal with a v2 debug lab package.
use super::*;

#[test]
fn ownserver_os08_lab_product_admission_does_not_grant_release_gate_authority() {
    let (secret, public) = package::generate_keypair().unwrap();
    let bytes = package::release::sign_release_package(
        b"test server",
        b"test installer",
        "x86_64",
        "test",
        17,
        &secret,
    )
    .unwrap();
    assert!(require_product_key(&public).is_ok());
    let parsed = package::verify_package(&bytes, &public).unwrap();
    assert!(package::release::require_install_identity(&parsed).is_ok());
    // Removing require_release_gate from the product path must make this fail,
    // unlike v1/unknown-key tests that already refuse at a later independent gate.
    let error =
        verify_release_package(&bytes, &public).expect_err("debug lab cannot certify release");
    assert_eq!(error.code, ErrorCode::PackageSignature);
    assert_eq!(
        error.detail,
        "laboratory build cannot pass own-server release gate"
    );
}
