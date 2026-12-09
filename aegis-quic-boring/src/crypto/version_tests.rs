//! Known-answer values from RFC 9369 Appendix A.
use super::{initial, keys, retry, secrets, suite::Suite, version::Version};
use quinn_proto::crypto::{HeaderKey, PacketKey};

#[test]
fn rfc9369_initial_keys() {
    let cid = hex::decode("8394c8f03e515708").unwrap();
    let client = initial::derive_for_version(b"client in", &cid, Version::V2);
    assert_eq!(hex::encode(client.key), "8b1a0bc121284290a29e0971b5cd045d");
    assert_eq!(hex::encode(client.iv), "91f73e2351d8fa91660e909f");
    assert_eq!(hex::encode(client.hp), "45b95e15235d6f45a6b19cbcb0294ba9");
    let server = initial::derive_for_version(b"server in", &cid, Version::V2);
    assert_eq!(hex::encode(server.key), "82db637861d55e1d011f19ea71d5d2a7");
    assert_eq!(hex::encode(server.iv), "dd13c276499c0249d3310652");
    assert_eq!(hex::encode(server.hp), "edf6d05c83121201b436e16877593c3a");
}

#[test]
fn rfc9369_retry_and_chacha_packet_and_update() {
    let cid = hex::decode("8394c8f03e515708").unwrap();
    let retry = hex::decode("cf6b3343cf0008f067a5502a4262b5746f6b656e").unwrap();
    let tag = retry::integrity_tag_for_version(&cid, &retry, Version::V2);
    assert_eq!(hex::encode(tag), "c8646ce8bfe33952d955543665dcc7b6");
    let mut payload = retry[5..].to_vec();
    payload.extend_from_slice(&tag);
    assert!(retry::is_valid_for_version(
        &cid,
        &retry[..5],
        &payload,
        Version::V2
    ));
    assert!(!retry::is_valid_for_version(
        &cid,
        &retry[..5],
        &payload,
        Version::V1
    ));
    let secret =
        hex::decode("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b").unwrap();
    let suite = Suite::ChaCha20Poly1305;
    let material = secrets::derive_for_version(suite, &secret, Version::V2);
    assert_eq!(
        hex::encode(&material.key),
        "3bfcddd72bcf02541d7fa0dd1f5f9eeea817e09a6963a0e6c7df0f9a1bab90f2"
    );
    assert_eq!(hex::encode(material.iv), "a6b5bc6ab7dafce30ffff5dd");
    assert_eq!(
        hex::encode(&material.hp),
        "d659760d2ba434a226fd37b35c69e2da8211d10c4f12538787d65645d5d1b8e2"
    );
    assert_eq!(
        hex::encode(&*secrets::next_secret_for_version(
            suite,
            &secret,
            Version::V2
        )),
        "c69374c49e3d2a9466fa689e49d476db5d0dfbc87d32ceeaa6343fd0ae4c7d88"
    );
    let (packet_key, header_key) = keys::keys_from_secret_for_version(suite, &secret, Version::V2);
    let mut packet = hex::decode("4200bff401").unwrap();
    packet.extend_from_slice(&[0; 16]);
    packet_key.encrypt(654360564, &mut packet, 4);
    header_key.encrypt(1, &mut packet);
    assert_eq!(
        hex::encode(packet),
        "5558b1c60ae7b6b932bc27d786f4bc2bb20f2162ba"
    );
}

#[test]
fn unknown_versions_are_refused() {
    for version in [0, 2, 0xff00_001d, 0x709a50c4, u32::MAX] {
        assert!(Version::try_from(version).is_err());
    }
}
