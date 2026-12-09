use super::*;

#[test]
fn independent_datagrams_authenticate_reordered_packets_and_reject_replay() {
    let mut material = [7; 64];
    material[32..].fill(8);
    let mut client = Keys::new(Zeroizing::new(material), true);
    let mut server = Keys::new(Zeroizing::new(material), false);
    let a = client.send.seal(&[0, 0], b"first").unwrap();
    let b = client.send.seal(&[0, 0], b"second").unwrap();
    assert_eq!(server.receive.open(&[0, 0], &b).unwrap(), b"second");
    assert_eq!(server.receive.open(&[0, 0], &a).unwrap(), b"first");
    assert!(server.receive.open(&[0, 0], &a).is_none());
    assert!(client.receive.open(&[0, 0], &a).is_none());
    let mut other = Keys::new(Zeroizing::new([8; 64]), false);
    assert!(other.receive.open(&[0, 0], &b).is_none());
}

#[test]
fn corruption_context_and_old_packets_cannot_advance_replay_window() {
    let mut sender = Codec::new(&[1; 32]);
    let mut receiver = Codec::new(&[1; 32]);
    let first = sender.seal(&[0, 0], b"").unwrap();
    let mut bad = first.to_vec();
    bad[5] ^= 0x80;
    assert!(receiver.open(&[0, 0], &bad).is_none());
    assert!(receiver.open(&[1, 0], &first).is_none());
    assert_eq!(receiver.open(&[0, 0], &first).unwrap(), b"");
    let mut last = Bytes::new();
    for _ in 0..130 {
        last = sender.seal(&[0, 0], b"next").unwrap();
    }
    assert!(receiver.open(&[0, 0], &last).is_some());
    assert!(receiver.open(&[0, 0], &first).is_none());
    assert!(receiver.open(&[0, 0], &[]).is_none());
}

#[test]
fn http_header_checks_bounds_and_accepts_authenticated_nonminimal_varints() {
    assert!(http_prefix(&[], 0).is_err());
    assert!(http_prefix(&[0x40], 0).is_err());
    assert!(http_prefix(&[0xff; 8], 0).is_err());
    assert!(http_prefix(&[1, 0], 0).unwrap().is_none());
    assert!(http_prefix(&[0], 0).unwrap().is_none());
    assert!(http_prefix(&[0, 1], 0).unwrap().is_none());
    let prefix = [0x40, 0, 0x40, 0];
    let mut sender = Codec::new(&[4; 32]);
    let mut receiver = Codec::new(&[4; 32]);
    let encoded = sender.seal(&prefix, b"nonminimal").unwrap();
    let parsed = http_prefix(&encoded, 0).unwrap().unwrap();
    assert_eq!(parsed, prefix);
    assert_eq!(receiver.open(parsed, &encoded).unwrap(), b"nonminimal");
}

#[test]
fn replay_window_accepts_127_but_rejects_128_and_shifts_by_127() {
    let prefix = [0, 0];
    let mut sender = Codec::new(&[2; 32]);
    let packets: Vec<_> = (0..=128)
        .map(|_| sender.seal(&prefix, b"packet").unwrap())
        .collect();
    let mut receiver = Codec::new(&[2; 32]);
    assert!(receiver.open(&prefix, &packets[128]).is_some());
    assert!(receiver.open(&prefix, &packets[1]).is_some());
    assert!(receiver.open(&prefix, &packets[0]).is_none());
    assert!(receiver.open(&prefix, &packets[1]).is_none());
    let mut shifted = Codec::new(&[2; 32]);
    assert!(shifted.open(&prefix, &packets[0]).is_some());
    assert!(shifted.open(&prefix, &packets[127]).is_some());
    assert!(shifted.open(&prefix, &packets[0]).is_none());
    assert!(shifted.open(&prefix, &packets[1]).is_some());
}

#[test]
fn exhausted_sequence_never_wraps_or_reuses_a_nonce() {
    let mut sender = Codec::new(&[2; 32]);
    sender.next = u64::MAX - 1;
    let packet = sender.seal(&[0, 0], b"last").unwrap();
    assert_eq!(&packet[2..10], &(u64::MAX - 1).to_be_bytes());
    for _ in 0..2 {
        assert!(sender
            .seal(&[0, 0], b"refused")
            .unwrap_err()
            .to_string()
            .contains("sequence_exhausted"));
        assert_eq!(sender.next, u64::MAX);
    }
}

#[test]
fn target_key_and_quarter_cannot_open_another_target_packet() {
    let mut a = Codec::new(&[3; 32]);
    let mut b = Codec::new(&[4; 32]);
    let packet_a = a.seal(&[0, 0], b"target-a").unwrap();
    let packet_b = b.seal(&[1, 0], b"target-b").unwrap();
    for (key, prefix, packet) in [
        ([3; 32], [1, 0], &packet_a),
        ([4; 32], [0, 0], &packet_a),
        ([3; 32], [1, 0], &packet_b),
        ([4; 32], [0, 0], &packet_b),
    ] {
        let mut receiver = Codec::new(&key);
        assert!(receiver.open(&prefix, packet).is_none());
        let mut rewritten = packet.to_vec();
        rewritten[..2].copy_from_slice(&prefix);
        assert!(receiver.open(&prefix, &rewritten).is_none());
        assert!(receiver.high.is_none());
    }
    assert_eq!(
        Codec::new(&[3; 32]).open(&[0, 0], &packet_a).unwrap(),
        b"target-a"
    );
    assert_eq!(
        Codec::new(&[4; 32]).open(&[1, 0], &packet_b).unwrap(),
        b"target-b"
    );
}

#[path = "quic_datagram_io_tests.rs"]
mod local_io;
