//! Forged QUIC server Initials, as an on-path observer builds them.
//!
//! The Initial keys follow from the destination connection ID in the clear
//! client Initial (RFC 9001, section 5.2). No server key, certificate or
//! session secret is used. Included by path in the library and binary tests.

use rustls::quic::Version;
use std::net::{SocketAddr, UdpSocket};

/// `CRYPTO_ERROR` carrying TLS alert 40, `handshake_failure`.
pub(crate) const HANDSHAKE_FAILURE: u16 = 0x128;

/// CONNECTION_CLOSE with `code`, CRYPTO frame type and no reason.
pub(crate) fn close(code: u16) -> Vec<u8> {
    let [high, low] = (0x4000 | code).to_be_bytes();
    vec![0x1c, high, low, 0x06, 0]
}

/// Frames no server may put in an Initial, or that break the TLS exchange:
/// a message out of order, a ServerHello that does not parse, one that picks
/// a suite nobody offered, and a STREAM frame.
pub(crate) fn unproven_frames() -> [(&'static str, Vec<u8>); 4] {
    let crypto = |message: &[u8]| {
        let mut frame = vec![0x06, 0, message.len() as u8];
        frame.extend_from_slice(message);
        frame
    };
    let mut hello = vec![2, 0, 0, 40, 3, 3];
    hello.extend_from_slice(&[0x5a; 32]);
    hello.extend_from_slice(&[0, 0x13, 0x7f, 0, 0, 0]);
    [
        ("out of order", crypto(&[11, 0, 0, 4, 0, 0, 0, 0])),
        ("malformed", crypto(&[2, 0, 0, 4, 0xff, 0xff, 0xff, 0xff])),
        ("unoffered suite", crypto(&hello)),
        ("stream frame", vec![0x08, 0, 0x5a]),
    ]
}

/// The server-side Initial datagram with `frames` for the connection
/// `initial` opened.
pub(crate) fn forged_initial(initial: &[u8], frames: &[u8]) -> Vec<u8> {
    assert_eq!(&initial[1..5], &[0, 0, 0, 1], "a QUIC v1 long header");
    let dcid_len = usize::from(initial[5]);
    let dcid = &initial[6..6 + dcid_len];
    let scid_at = 6 + dcid_len;
    let scid = &initial[scid_at + 1..scid_at + 1 + usize::from(initial[scid_at])];
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .expect("TLS 1.3 suite")
        .quic_suite()
        .expect("QUIC Initial suite");
    let keys = suite.keys(dcid, rustls::Side::Server, Version::V1);

    // Long header, Initial, two-byte packet number. The client's source
    // connection ID is the destination; our own is arbitrary.
    let mut packet = vec![0xc1, 0, 0, 0, 1, scid.len() as u8];
    packet.extend_from_slice(scid);
    packet.push(8);
    packet.extend_from_slice(&[0x11; 8]);
    packet.push(0);
    // The frames, then PADDING.
    let mut payload = frames.to_vec();
    payload.resize(payload.len().max(48), 0);
    let length = 2 + payload.len() + keys.local.packet.tag_len();
    packet.extend_from_slice(&(0x4000 | length as u16).to_be_bytes());
    let number_at = packet.len();
    packet.extend_from_slice(&[0, 0]);
    let tag = keys
        .local
        .packet
        .encrypt_in_place(0, &packet, &mut payload)
        .expect("seal");
    packet.extend_from_slice(&payload);
    packet.extend_from_slice(tag.as_ref());
    let sample = packet[number_at + 4..number_at + 4 + keys.local.header.sample_len()].to_vec();
    let (first, rest) = packet.split_first_mut().expect("header");
    keys.local
        .header
        .encrypt_in_place(&sample, first, &mut rest[number_at - 1..number_at + 1])
        .expect("header protection");
    packet
}

/// A UDP listener on `address` that owns no TLS identity and answers every
/// client Initial with [`forged_initial`].
pub(crate) struct Forger {
    pub(crate) address: SocketAddr,
    pub(crate) forged: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Forger {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Forger {
    pub(crate) fn start(address: SocketAddr, frames: Vec<u8>) -> std::io::Result<Self> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let socket = UdpSocket::bind(address)?;
        socket.set_nonblocking(true)?;
        let address = socket.local_addr()?;
        let socket = tokio::net::UdpSocket::from_std(socket)?;
        let forged = std::sync::Arc::new(AtomicUsize::new(0));
        let seen = forged.clone();
        let task = tokio::spawn(async move {
            let mut buffer = vec![0; 65_535];
            while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
                // A long header Initial of QUIC v1 (type bits 00).
                if length < 1200 || buffer[0] & 0xb0 != 0x80 {
                    continue;
                }
                let datagram = forged_initial(&buffer[..length], &frames);
                if socket.send_to(&datagram, peer).await.is_ok() {
                    seen.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        Ok(Self {
            address,
            forged,
            task,
        })
    }
}
