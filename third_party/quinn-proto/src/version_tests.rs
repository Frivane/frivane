use super::*;

#[test]
fn long_headers_use_all_four_v2_types_and_preserve_flags() {
    for (v1, v2) in [
        (0xc3, 0xd3),
        (0xd1, 0xe1),
        (0xe2, 0xf2),
        (0xcf, 0xdf),
        (0xff, 0xcf),
    ] {
        assert_eq!(encode_long(v1, V2), v2);
        assert_eq!(decode_long(v2, V2), v1);
        assert_eq!(encode_long(v1, V1), v1);
        assert_eq!(decode_long(v1, V1), v1);
    }
}

#[test]
fn version_information_rejects_missing_mismatch_zero_duplicate_and_bad_length() {
    for raw in [&[0; 4][..], &[0; 3][..], &[0; 5][..]] {
        assert!(TransportParameters::read(
            Side::Server,
            &mut [&[0x11, raw.len() as u8][..], raw].concat().as_slice()
        )
        .is_err());
    }
    let encoded = [0x11, 8, 0x6b, 0x33, 0x43, 0xcf, 0x6b, 0x33, 0x43, 0xcf];
    let parsed = TransportParameters::read(Side::Server, &mut encoded.as_slice()).unwrap();
    assert!(validate(&parsed, V2, Side::Server).is_ok());
    assert!(validate(&parsed, V1, Side::Server).is_err());
    assert!(validate(&TransportParameters::default(), V2, Side::Client).is_err());
    assert!(
        TransportParameters::read(Side::Server, &mut [encoded, encoded].concat().as_slice())
            .is_err()
    );
}

#[test]
fn wrong_version_retry_initial_and_handshake_are_dropped() {
    for first in [0xc0, 0xd0, 0xe0, 0xf0] {
        let mut bytes = vec![first];
        bytes.extend_from_slice(&V1.to_be_bytes());
        assert!(!accepts_packet(&bytes, V2));
        bytes[1..5].copy_from_slice(&V2.to_be_bytes());
        assert!(!accepts_packet(&bytes, V1));
        assert!(accepts_packet(&bytes, V2));
    }
}

#[test]
fn server_advertises_only_enabled_versions() {
    for versions in [&[V2][..], &[V1, V2][..]] {
        let mut params = TransportParameters::default();
        configure(&mut params, V2, versions, Side::Server);
        let info = params.version_information.unwrap();
        assert_eq!(info.v1, versions.contains(&V1));
        assert!(info.v2);
    }
    let mut params = TransportParameters::default();
    configure(&mut params, V1, &[V1, V2], Side::Client);
    assert!(params.version_information.is_none());
}

#[test]
fn v2_client_advertises_only_chosen_version_for_any_endpoint_list() {
    for versions in [&[V2][..], &[V1, V2][..], &[V1, 0xff00_001d, V2][..]] {
        let mut params = TransportParameters::default();
        configure(&mut params, V2, versions, Side::Client);
        let mut wire = Vec::new();
        params.version_information.unwrap().write(&mut wire);
        assert_eq!(wire, [0x11, 8, 0x6b, 0x33, 0x43, 0xcf, 0x6b, 0x33, 0x43, 0xcf]);
        let parsed = TransportParameters::read(Side::Server, &mut wire.as_slice()).unwrap();
        assert!(validate(&parsed, V2, Side::Server).is_ok());
        assert_eq!(parsed.version_information, params.version_information);
    }
}
