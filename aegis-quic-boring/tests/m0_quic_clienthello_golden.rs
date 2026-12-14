//! M0 reference test for the browser-profile move (browsers line, 2026-11-17).
//!
//! Pins the QUIC ClientHello this crate emits for the stable Chrome 157
//! profile: legacy fields, the cipher list in order, and every extension body,
//! sorted by type because the extension order is permuted per connection.
//! Only per-connection values are rewritten: the random and session id are
//! zeroed, key-share keys keep their group and length, the GREASE ECH config
//! id, enc and payload keep their lengths (the payload length is checked
//! against BoringSSL's four sizes), and the transport parameters are sorted
//! with the GREASE version and GREASE parameter ids masked.
//!
//! `AEGIS_M0_BLESS=1` rewrites the golden text from the current code. Use it
//! only on the commit that introduces this file, never during a move.

#![cfg(feature = "boring")]

mod support;

use std::sync::Arc;

use aegis_quic_boring::config::ctx::Trust;
use aegis_quic_boring::session::client_config::ChromeQuicClientConfig;
use quinn_proto::crypto::ClientConfig;

const GOLDEN: &str = include_str!("golden/m0-chrome-quic-clienthello.txt");
const GOLDEN_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/golden/m0-chrome-quic-clienthello.txt"
);
const GREASE_ECH_PAYLOADS: [usize; 4] = [144, 176, 208, 240];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn be16(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]))
}

fn grease16(value: u16) -> bool {
    let [hi, lo] = value.to_be_bytes();
    hi == lo && hi & 0x0f == 0x0a
}

fn u16_list(list: &[u8]) -> String {
    list.chunks_exact(2)
        .map(|pair| {
            let value = u16::from_be_bytes([pair[0], pair[1]]);
            if grease16(value) {
                "GREASE".to_owned()
            } else {
                format!("{value:04x}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn client_hello() -> Vec<u8> {
    let config = Arc::new(
        ChromeQuicClientConfig::new(vec![b"h3".to_vec()], Trust::System)
            .expect("build Chrome QUIC client config"),
    );
    let params = support::enrolled_client_parameters();
    let mut session = config
        .start_session(1, "relay.test", &params)
        .expect("start session");
    let mut buf = Vec::new();
    session.write_handshake(&mut buf);
    buf
}

fn varint(data: &[u8], at: usize) -> (u64, usize) {
    let len = 1usize << (data[at] >> 6);
    let mut raw = 0u64;
    for byte in &data[at..at + len] {
        raw = (raw << 8) | u64::from(*byte);
    }
    (raw & ((1u64 << (8 * len - 2)) - 1), at + len)
}

fn transport_parameters(body: &[u8]) -> String {
    let mut params = Vec::new();
    let mut at = 0;
    while at < body.len() {
        let (id, next) = varint(body, at);
        let (len, value_at) = varint(body, next);
        let end = value_at + usize::try_from(len).expect("length");
        params.push((id, body[value_at..end].to_vec()));
        at = end;
    }
    assert_eq!(at, body.len(), "transport parameter block");
    let mut lines = params
        .into_iter()
        .map(|(id, value)| {
            if id >= 27 && (id - 27) % 31 == 0 {
                format!("  tp GREASE len={}", value.len())
            } else if id == 0x11 {
                let mut versions = value
                    .chunks_exact(4)
                    .map(|chunk| u32::from_be_bytes(chunk.try_into().expect("4 bytes")))
                    .map(|v| {
                        if v & 0x0f0f_0f0f == 0x0a0a_0a0a {
                            "GREASE".to_owned()
                        } else {
                            format!("{v:08x}")
                        }
                    })
                    .collect::<Vec<_>>();
                let chosen = versions.remove(0);
                versions.sort();
                format!(
                    "  tp {id:#x} chosen={chosen} available={}",
                    versions.join(",")
                )
            } else {
                format!("  tp {id:#x} {}", hex(&value))
            }
        })
        .collect::<Vec<_>>();
    lines.sort();
    lines.join("\n")
}

fn extension(kind: u16, body: &[u8]) -> String {
    let name = if grease16(kind) {
        "GREASE".to_owned()
    } else {
        format!("{kind:04x}")
    };
    let detail = match kind {
        0x000a | 0x000d => format!("list={}", u16_list(&body[2..])),
        0x002b => format!("list={}", u16_list(&body[1..])),
        0x0033 => {
            let mut at = 2;
            let mut shares = Vec::new();
            while at < body.len() {
                let key = be16(body, at + 2);
                shares.push(format!("{}:{key}", u16_list(&body[at..at + 2])));
                at += 4 + key;
            }
            format!("shares={}", shares.join(","))
        }
        0xfe0d => {
            let enc = be16(body, 6);
            let payload = be16(body, 8 + enc);
            assert!(
                GREASE_ECH_PAYLOADS.contains(&payload),
                "ECH payload {payload}"
            );
            // Stock AWS-LC picks the GREASE AEAD by CPU: AES-128-GCM (0x0001)
            // with hardware AES, ChaCha20-Poly1305 (0x0003) without. That is a
            // platform parameter, not a profile value. The product pins 0x0001
            // with the AES-hardware override; tests/no_aes_hardware.rs checks it.
            let aead = be16(body, 3);
            assert!(
                matches!(aead, 0x0001 | 0x0003),
                "ECH GREASE AEAD {aead:#06x}"
            );
            format!(
                "header={} aead=platform config_id=* enc_len={enc} payload=144|176|208|240",
                hex(&body[..3])
            )
        }
        0x0039 => format!("transport_parameters\n{}", transport_parameters(body)),
        _ => format!("body={}", hex(body)),
    };
    let length = if matches!(kind, 0x0033 | 0x0039 | 0xfe0d) {
        "*".to_owned()
    } else {
        body.len().to_string()
    };
    format!("ext {name} len={length} {detail}")
}

fn normalized(message: &[u8]) -> String {
    assert_eq!(message[0], 1, "ClientHello");
    let declared = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
    assert_eq!(4 + declared, message.len(), "one handshake message");
    let hello = &message[4..];
    let mut out = vec![format!("legacy_version {}", hex(&hello[..2]))];
    let mut at = 34;
    out.push(format!("session_id_len {}", hello[at]));
    at += 1 + usize::from(hello[at]);
    let ciphers = be16(hello, at);
    out.push(format!(
        "ciphers {}",
        u16_list(&hello[at + 2..at + 2 + ciphers])
    ));
    at += 2 + ciphers;
    let compression = usize::from(hello[at]);
    out.push(format!(
        "compression {}",
        hex(&hello[at..at + 1 + compression])
    ));
    at += 1 + compression;
    let end = at + 2 + be16(hello, at);
    assert_eq!(end, hello.len(), "extensions end the ClientHello");
    at += 2;
    let mut extensions = Vec::new();
    while at < end {
        let kind = u16::try_from(be16(hello, at)).expect("u16");
        let length = be16(hello, at + 2);
        extensions.push((kind, hello[at + 4..at + 4 + length].to_vec()));
        at += 4 + length;
    }
    extensions.sort_by_key(|(kind, _)| *kind);
    out.extend(extensions.iter().map(|(kind, body)| extension(*kind, body)));
    out.join("\n") + "\n"
}

#[test]
fn m0_chrome_157_quic_clienthello_matches_the_golden_text() {
    let first = normalized(&client_hello());
    for _ in 0..16 {
        assert_eq!(
            normalized(&client_hello()),
            first,
            "only per-connection values vary"
        );
    }
    if std::env::var_os("AEGIS_M0_BLESS").is_some() {
        std::fs::write(GOLDEN_PATH, &first).expect("write M0 golden");
        return;
    }
    assert_eq!(first, GOLDEN, "M0 Chrome QUIC ClientHello golden changed");
}
