use super::*;
#[cfg(all(feature = "aws-lc-rs", not(feature = "ring")))]
use aws_lc_rs::hkdf;
#[cfg(feature = "ring")]
use ring::hkdf;

#[test]
fn quic_v2_retry_and_new_tokens_cannot_cross_versions() {
    let key = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(&[0x42; 32]);
    let mut rng = rand::rng();
    for payload in [
        TokenPayload::Retry {
            address: "127.0.0.1:4433".parse().unwrap(),
            orig_dst_cid: ConnectionId::new(&[4; 8]),
            issued: UNIX_EPOCH,
        },
        TokenPayload::Validation {
            ip: "127.0.0.1".parse().unwrap(),
            issued: UNIX_EPOCH,
        },
    ] {
        let token = Token::new(payload, &mut rng);
        for (version, other) in [(1, crate::version::V2), (crate::version::V2, 1)] {
            let bytes = token.encode_for_version(&key, version);
            assert!(Token::decode_for_version(&key, &bytes, version).is_some());
            assert!(Token::decode_for_version(&key, &bytes, other).is_none());
        }
    }
}
