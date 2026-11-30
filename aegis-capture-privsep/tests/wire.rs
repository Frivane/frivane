//! F20 grant protocol framing: exact lengths, closed refusal set, bounded pins.

use aegis_capture_privsep::wire::{
    decode_message, Grant, IfName, Message, OriginQuery, Refusal, Reply, Request, WireError,
    GRANT_FIXED_LEN, ORIGIN_QUERY_LEN, ORIGIN_REPLY_LEN, REFUSAL_LEN, REQUEST_LEN,
};
use std::net::{Ipv6Addr, SocketAddrV4};

fn name() -> IfName {
    IfName::new("aegis-tun0").unwrap()
}

#[test]
fn interface_names_follow_kernel_bounds() {
    assert!(IfName::new("aegis-tun0").is_ok());
    for bad in [
        "",
        ".",
        "..",
        "a/b",
        "sixteen-bytes-xx",
        "tun 0",
        "t\u{fc}n",
    ] {
        assert!(IfName::new(bad).is_err(), "{bad:?}");
    }
    let field = name().to_field();
    assert_eq!(&field[..10], b"aegis-tun0");
    assert!(field[10..].iter().all(|byte| *byte == 0));
    assert_eq!(IfName::from_field(&field).unwrap(), name());
    let mut gap = field;
    gap[12] = b'x';
    assert_eq!(IfName::from_field(&gap), Err(WireError::InterfaceName));
    assert_eq!(
        IfName::from_field(&[0u8; 16]),
        Err(WireError::InterfaceName)
    );
    assert_eq!(IfName::from_field(&field[..15]), Err(WireError::Length));
}

#[test]
fn request_roundtrip_and_exact_framing() {
    let request = Request {
        generation: 0x1122_3344_5566_7788,
        ifname: name(),
    };
    let bytes = request.encode();
    assert_eq!(bytes.len(), REQUEST_LEN);
    assert_eq!(Request::decode(&bytes).unwrap(), request);
    let mut long = bytes.clone();
    long.push(0);
    assert_eq!(Request::decode(&long), Err(WireError::Length));
    assert_eq!(
        Request::decode(&bytes[..bytes.len() - 1]),
        Err(WireError::Length)
    );
    let mut magic = bytes.clone();
    magic[0] = b'X';
    assert_eq!(Request::decode(&magic), Err(WireError::Magic));
    let mut version = bytes.clone();
    version[4] = 2;
    assert_eq!(Request::decode(&version), Err(WireError::Version));
    let zero = Request {
        generation: 0,
        ifname: name(),
    }
    .encode();
    assert_eq!(Request::decode(&zero), Err(WireError::Generation));
}

#[test]
fn grant_roundtrip_bounds_pinned_relay_excludes() {
    let pin: Ipv6Addr = "2001:db8::10".parse().unwrap();
    let grant = Grant {
        generation: 7,
        ifname: name(),
        ifindex: 42,
        pinned: vec![pin],
    };
    let bytes = grant.encode().unwrap();
    assert_eq!(bytes.len(), GRANT_FIXED_LEN + 16);
    assert_eq!(Reply::decode(&bytes).unwrap(), Reply::Grant(grant.clone()));
    let mut long = bytes.clone();
    long.push(0);
    assert_eq!(Reply::decode(&long), Err(WireError::Length));
    let mut count = bytes.clone();
    count[GRANT_FIXED_LEN - 1] = 2;
    assert_eq!(Reply::decode(&count), Err(WireError::Length));
    let many: Vec<Ipv6Addr> = (1..=9u16)
        .map(|index| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, index))
        .collect();
    assert_eq!(
        Grant {
            pinned: many,
            ..grant.clone()
        }
        .encode(),
        Err(WireError::PinnedCount)
    );
    for bad in ["::", "::1", "ff02::1", "::ffff:192.0.2.1"] {
        let address: Ipv6Addr = bad.parse().unwrap();
        assert_eq!(
            Grant {
                pinned: vec![address],
                ..grant.clone()
            }
            .encode(),
            Err(WireError::PinnedAddress),
            "{bad}"
        );
    }
    assert_eq!(
        Grant {
            pinned: vec![pin, pin],
            ..grant.clone()
        }
        .encode(),
        Err(WireError::PinnedAddress)
    );
    assert_eq!(
        Grant {
            ifindex: 0,
            ..grant.clone()
        }
        .encode(),
        Err(WireError::InterfaceIndex)
    );
    assert_eq!(
        Grant {
            generation: 0,
            ..grant.clone()
        }
        .encode(),
        Err(WireError::Generation)
    );
    let mut duplicate = Grant {
        pinned: vec![pin, "2001:db8::11".parse().unwrap()],
        ..grant
    }
    .encode()
    .unwrap();
    let first = duplicate[GRANT_FIXED_LEN..GRANT_FIXED_LEN + 16].to_vec();
    duplicate[GRANT_FIXED_LEN + 16..].copy_from_slice(&first);
    assert_eq!(Reply::decode(&duplicate), Err(WireError::PinnedAddress));
}

#[test]
fn refusals_and_origin_answers_are_closed_sets() {
    for refusal in [
        Refusal::Stale,
        Refusal::Busy,
        Refusal::Identity,
        Refusal::Malformed,
        Refusal::Unavailable,
    ] {
        let bytes = refusal.encode();
        assert_eq!(bytes.len(), REFUSAL_LEN);
        assert_eq!(Reply::decode(&bytes).unwrap(), Reply::Refused(refusal));
        assert_eq!(Refusal::from_code(refusal.code()), Some(refusal));
    }
    let mut unknown = Refusal::Busy.encode();
    unknown[5] = 99;
    assert_eq!(Reply::decode(&unknown), Err(WireError::Refusal));
    let found: SocketAddrV4 = "198.51.100.7:443".parse().unwrap();
    let answer = Reply::encode_origin(Some(found));
    assert_eq!(answer.len(), ORIGIN_REPLY_LEN);
    assert_eq!(Reply::decode(&answer).unwrap(), Reply::Origin(Some(found)));
    assert_eq!(
        Reply::decode(&Reply::encode_origin(None)).unwrap(),
        Reply::Origin(None)
    );
    let mut absent_with_data = Reply::encode_origin(None);
    absent_with_data[7] = 1;
    assert_eq!(Reply::decode(&absent_with_data), Err(WireError::Origin));
    let zero_port = Reply::encode_origin(Some("198.51.100.7:0".parse().unwrap()));
    assert_eq!(Reply::decode(&zero_port), Err(WireError::Origin));
    let unspecified = Reply::encode_origin(Some("0.0.0.0:53".parse().unwrap()));
    assert_eq!(Reply::decode(&unspecified), Err(WireError::Origin));
}

#[test]
fn origin_query_roundtrip_and_message_dispatch() {
    let query = OriginQuery {
        generation: 9,
        peer: "127.0.0.1:40000".parse().unwrap(),
    };
    let bytes = query.encode();
    assert_eq!(bytes.len(), ORIGIN_QUERY_LEN);
    assert_eq!(decode_message(&bytes).unwrap(), Message::Origin(query));
    let request = Request {
        generation: 9,
        ifname: name(),
    };
    assert_eq!(
        decode_message(&request.encode()).unwrap(),
        Message::Request(request)
    );
    assert!(decode_message(b"AECG").is_err());
    assert_eq!(
        decode_message(&Refusal::Busy.encode()),
        Err(WireError::Magic)
    );
    let zero_port = OriginQuery {
        generation: 9,
        peer: "127.0.0.1:0".parse().unwrap(),
    }
    .encode();
    assert_eq!(decode_message(&zero_port), Err(WireError::Port));
    let zero_generation = OriginQuery {
        generation: 0,
        peer: "127.0.0.1:40000".parse().unwrap(),
    }
    .encode();
    assert_eq!(decode_message(&zero_generation), Err(WireError::Generation));
}
