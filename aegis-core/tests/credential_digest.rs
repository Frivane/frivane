//! Credential matching must retain exact byte equality after hashing.
use aegis_core::credential_digest::matches;

#[test]
fn credential_digest_exact_values_match_across_sha256_block_boundaries() {
    for size in [0, 1, 31, 32, 55, 56, 63, 64, 65, 127, 128, 255] {
        let secret = vec![b'x'; size];
        assert!(matches(&secret, &secret));
        let mut longer = secret.clone();
        longer.push(0);
        assert!(!matches(&secret, &longer));
        assert!(!matches(&longer, &secret));
    }
}

#[test]
fn credential_digest_equal_length_differences_and_nul_padding_are_rejected() {
    let secret = b"synthetic-credential";
    for index in 0..secret.len() {
        let mut changed = secret.to_vec();
        changed[index] ^= 1;
        assert!(!matches(secret, &changed));
    }
    assert!(!matches(b"secret", b"secret\0"));
    assert!(!matches(b"secret\0", b"secret"));
    assert!(matches(b"\0secret\0", b"\0secret\0"));
}
