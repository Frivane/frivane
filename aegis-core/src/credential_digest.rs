//! Credential equality without a secret-length shortcut in the comparison.
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub fn matches(candidate: &[u8], expected: &[u8]) -> bool {
    let candidate: [u8; 32] = Sha256::digest(candidate).into();
    let expected: [u8; 32] = Sha256::digest(expected).into();
    bool::from(candidate.ct_eq(&expected))
}
