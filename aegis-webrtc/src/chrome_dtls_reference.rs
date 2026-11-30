//! The Chrome 157 DTLS ClientHello captured on linux-builder, with random, cookie and
//! key-share public keys set to zero. The generator test lives next to the
//! vendored DTLS stack and compares its ClientHello to this file.

#[test]
fn captured_client_hello_is_1413_bytes_with_chrome_suites_and_extensions() {
    let body = include_bytes!("../fixtures/chrome-157-dtls-clienthello.bin");
    assert_eq!(body.len(), 1413);
    assert_eq!(&body[..2], &[0xfe, 0xfd]);
    assert_eq!(body[34], 0, "session id length");
    assert_eq!(body[35], 0, "cookie length");
    assert_eq!(&body[36..38], &[0x00, 0x1c], "fourteen cipher suites");
    let suites = &body[38..66];
    assert_eq!(
        suites,
        [
            0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8,
            0xc0, 0x09, 0xc0, 0x13, 0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x9c, 0x00, 0x2f, 0x00, 0x35,
        ]
    );
    // compression null, then extensions. The last extension is
    // extended_master_secret (type 23, empty).
    assert_eq!(&body[body.len() - 4..], &[0x00, 0x17, 0x00, 0x00]);
}
