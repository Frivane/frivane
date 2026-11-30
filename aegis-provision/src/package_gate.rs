//! Raw cryptographic verification is not authorization of an installation key.
use crate::{package, ErrorCode, Lang, ProvisionError};

pub fn release_verification_key() -> Result<[u8; 32], ProvisionError> {
    aegis_own_server_policy::default_release_key().map_err(refused)
}

pub(crate) fn require_product_key(public: &[u8; 32]) -> Result<(), ProvisionError> {
    aegis_own_server_policy::require_product_key(public).map_err(refused)
}

pub fn laboratory_package_keys_enabled() -> bool {
    aegis_own_server_policy::laboratory_keys_enabled()
}

pub fn verify_release_package(
    bytes: &[u8],
    public: &[u8; 32],
) -> Result<package::Package, ProvisionError> {
    aegis_own_server_policy::require_release_gate(public).map_err(refused)?;
    let package = package::verify_package(bytes, public)?;
    package::release::require_install_identity(&package)?;
    Ok(package)
}

fn refused(message: &str) -> ProvisionError {
    ProvisionError::new(ErrorCode::PackageSignature, message, Lang::En)
}

#[cfg(all(test, feature = "own-server-lab", debug_assertions))]
#[path = "package_lab_gate_tests.rs"]
mod lab_gate_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ownserver_os08_swapping_valid_package_and_adjacent_key_does_not_grant_authority() {
        let (secret, public) = package::generate_keypair().unwrap();
        let bytes = package::sign_package(
            b"fixture server",
            b"fixture installer",
            "x86_64",
            "test",
            &secret,
        )
        .unwrap();
        assert!(package::verify_package(&bytes, &public).is_ok());
        assert!(verify_release_package(&bytes, &public).is_err());
        assert!(aegis_own_server_policy::require_release_key(&public).is_err());
    }
}
