use super::*;

use std::io::{BufReader, BufWriter};

#[test]
fn test_hello_verify_request_rejects_trailing_cookie_bytes() {
    for body in [&[0xfe, 0xff, 0x01, 0xaa, 0xbb][..], &[0xfe, 0xff, 0, 0xbb]] {
        let mut reader = body;
        assert!(
            HandshakeMessageHelloVerifyRequest::unmarshal(&mut reader).is_err(),
            "accepted bytes beyond the declared cookie: {body:02x?}"
        );
    }
}

#[test]
fn test_hello_verify_request_respects_handshake_length() -> Result<()> {
    let mut raw = vec![3, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 4, 0xfe, 0xff, 1, 0xaa];
    raw.push(0xbb); // Outside the declared handshake body, not part of the cookie.
    let mut reader = raw.as_slice();
    let handshake = Handshake::unmarshal(&mut reader)?;
    let HandshakeMessage::HelloVerifyRequest(hello) = handshake.handshake_message else {
        panic!("expected HelloVerifyRequest");
    };
    assert_eq!(hello.cookie, [0xaa]);
    assert_eq!(reader, [0xbb]);
    Ok(())
}

#[test]
fn test_hello_verify_request_rejects_truncated_cookie() {
    for body in [&[0xfe, 0xff, 2, 0xaa][..], &[0xfe, 0xff, 1]] {
        let mut reader = body;
        assert!(HandshakeMessageHelloVerifyRequest::unmarshal(&mut reader).is_err());
    }
    // A byte after the handshake boundary must not complete a truncated cookie.
    let raw = [
        3, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 4, 0xfe, 0xff, 2, 0xaa, 0xbb,
    ];
    assert!(Handshake::unmarshal(&mut &raw[..]).is_err());
    // The declared handshake body itself must also be complete.
    let raw = [3, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 5, 0xfe, 0xff, 1, 0xaa];
    assert!(Handshake::unmarshal(&mut &raw[..]).is_err());
}

#[test]
fn test_hello_verify_request_exact_cookie_lengths() -> Result<()> {
    for length in [0, 1, 255] {
        let hello = HandshakeMessageHelloVerifyRequest {
            version: PROTOCOL_VERSION1_0,
            cookie: vec![0xaa; length],
        };
        let mut raw = vec![];
        hello.marshal(&mut raw)?;
        assert_eq!(
            HandshakeMessageHelloVerifyRequest::unmarshal(&mut raw.as_slice())?,
            hello
        );
    }
    Ok(())
}

#[test]
fn test_handshake_message_hello_verify_request() -> Result<()> {
    let raw_hello_verify_request = vec![
        0xfe, 0xff, 0x14, 0x25, 0xfb, 0xee, 0xb3, 0x7c, 0x95, 0xcf, 0x00, 0xeb, 0xad, 0xe2, 0xef,
        0xc7, 0xfd, 0xbb, 0xed, 0xf7, 0x1f, 0x6c, 0xcd,
    ];
    let parsed_hello_verify_request = HandshakeMessageHelloVerifyRequest {
        version: ProtocolVersion {
            major: 0xFE,
            minor: 0xFF,
        },
        cookie: vec![
            0x25, 0xfb, 0xee, 0xb3, 0x7c, 0x95, 0xcf, 0x00, 0xeb, 0xad, 0xe2, 0xef, 0xc7, 0xfd,
            0xbb, 0xed, 0xf7, 0x1f, 0x6c, 0xcd,
        ],
    };

    let mut reader = BufReader::new(raw_hello_verify_request.as_slice());
    let c = HandshakeMessageHelloVerifyRequest::unmarshal(&mut reader)?;
    assert_eq!(
        c, parsed_hello_verify_request,
        "parsed_hello_verify_request unmarshal: got {c:?}, want {parsed_hello_verify_request:?}"
    );

    let mut raw = vec![];
    {
        let mut writer = BufWriter::<&mut Vec<u8>>::new(raw.as_mut());
        c.marshal(&mut writer)?;
    }
    assert_eq!(
        raw, raw_hello_verify_request,
        "parsed_hello_verify_request marshal: got {raw:?}, want {raw_hello_verify_request:?}"
    );

    Ok(())
}
