use super::*;

fn open(limit: u32, count: u32) -> Frame {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(limit | (1 << 31)).to_be_bytes());
    bytes.extend_from_slice(&count.to_be_bytes());
    Frame {
        id: [1; 32],
        sequence: 0,
        ack: 0,
        flags: OPEN | protocol::ROTATE,
        data: Bytes::from(bytes),
    }
}

#[test]
fn rotation_requires_explicit_paired_budget_and_bounded_download_negotiation() {
    let mut limits = Limits::default();
    assert!(negotiation(&mut open(12288, 2048), &limits).is_err());
    limits.tcp_rotation.enabled = true;
    for (limit, frame) in [(10240, 2048), (12288, 0), (12288, 2049), (16384, 4096)] {
        assert!(negotiation(&mut open(limit, frame), &limits).is_err());
    }
    let mut frame = open(12288, 2048);
    assert_eq!(negotiation(&mut frame, &limits).unwrap(), Some(2048));
    assert_eq!(frame.flags, OPEN);
    assert!(frame.data.is_empty());
    let mut frame = open(12288, 2048);
    frame.sequence = 1;
    assert!(negotiation(&mut frame, &limits).is_err());
    let mut legacy = Frame {
        id: [1; 32],
        sequence: 0,
        ack: 0,
        flags: OPEN,
        data: Bytes::new(),
    };
    assert_eq!(negotiation(&mut legacy, &Limits::default()).unwrap(), None);
}

#[test]
fn rotating_listener_rejects_legacy_open_before_admission() {
    let mut limits = Limits::default();
    limits.tcp_rotation.enabled = true;
    let mut legacy = Frame {
        id: [2; 32],
        sequence: 0,
        ack: 0,
        flags: OPEN,
        data: Bytes::new(),
    };
    assert!(negotiation(&mut legacy, &limits).is_err());
}

#[test]
fn accounting_mode_is_negotiated_and_old_directional_peers_require_explicit_setting() {
    let mut limits = Limits::default();
    limits.tcp_rotation.enabled = true;
    let mut directional = open(12288, 2048);
    let mut bytes = directional.data.to_vec();
    bytes[..4].copy_from_slice(&12288u32.to_be_bytes());
    directional.data = Bytes::from(bytes);
    assert!(negotiation(&mut directional, &limits).is_err());
    limits.tcp_rotation.accounting = crate::TcpRotationAccounting::PerDirection;
    assert!(negotiation(&mut open(12288, 2048), &limits).is_err());
    directional.flags = OPEN | protocol::ROTATE;
    assert_eq!(negotiation(&mut directional, &limits).unwrap(), Some(2048));
}
