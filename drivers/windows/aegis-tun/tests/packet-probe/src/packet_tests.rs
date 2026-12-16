use super::*;

fn request(v6: bool, payload: usize) -> Vec<u8> {
    let header = if v6 { 40 } else { 20 };
    let mut packet = vec![0x5a; header + 8 + payload];
    packet[..header + 8].fill(0);
    packet[header] = if v6 { 128 } else { 8 };
    if v6 {
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((8 + payload) as u16).to_be_bytes());
        packet[6] = 58;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&V6_LOCAL);
        packet[24..40].copy_from_slice(&V6_PEER);
        let pseudo = sum(&packet[8..40]) + (8 + payload) as u32 + 58;
        checksum(&mut packet[40..], 2, pseudo);
    } else {
        packet[0] = 0x45;
        let length = packet.len() as u16;
        packet[2..4].copy_from_slice(&length.to_be_bytes());
        packet[8] = 64;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&V4_LOCAL);
        packet[16..20].copy_from_slice(&V4_PEER);
        checksum(&mut packet[..20], 10, 0);
        checksum(&mut packet[20..], 2, 0);
    }
    packet
}

#[test]
fn replies_have_correct_lengths_addresses_and_checksums() {
    for v6 in [false, true] {
        for payload in [0, 1, 17, 1000, 1232] {
            let input = request(v6, payload);
            let reply = echo_reply(&input).unwrap();
            assert_eq!(reply.len(), input.len());
            if v6 {
                assert_eq!(reply[8..24], V6_PEER);
                assert_eq!(reply[24..40], V6_LOCAL);
                assert_eq!(reply[40], 129);
                assert_eq!(finish(sum(&reply[8..]) + (reply.len() - 40) as u32 + 58), 0);
            } else {
                assert_eq!(reply[12..16], V4_PEER);
                assert_eq!(reply[16..20], V4_LOCAL);
                assert_eq!(reply[20], 0);
                assert_eq!(finish(sum(&reply[..20])), 0);
                assert_eq!(finish(sum(&reply[20..])), 0);
            }
        }
    }
}

#[test]
fn rejects_truncated_corrupt_fragmented_and_foreign_packets() {
    for v6 in [false, true] {
        let packet = request(v6, 32);
        for length in 0..packet.len() {
            assert!(echo_reply(&packet[..length]).is_none());
        }
        let mut corrupt = packet.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(echo_reply(&corrupt).is_none());
        let mut foreign = packet.clone();
        foreign[if v6 { 39 } else { 19 }] = 3;
        assert!(echo_reply(&foreign).is_none());
    }
    let mut fragment = request(false, 32);
    fragment[6] = 0x20;
    checksum(&mut fragment[..20], 10, 0);
    assert!(echo_reply(&fragment).is_none());
}

fn transport(v6: bool, protocol: u8, payload: usize) -> Vec<u8> {
    let mut packet = request(v6, payload);
    if v6 {
        packet[6] = protocol;
        let pseudo = sum(&packet[8..40]) + (packet.len() - 40) as u32 + u32::from(protocol);
        checksum(&mut packet[40..], 6, pseudo);
    } else {
        packet[9] = protocol;
        checksum(&mut packet[..20], 10, 0);
    }
    packet
}

#[test]
fn reflects_tcp_and_udp_with_valid_checksums() {
    for v6 in [false, true] {
        for protocol in [6, 17] {
            let input = transport(v6, protocol, 33);
            assert!(echo_reply(&input).is_none());
            let output = reply(&input).unwrap();
            let header = if v6 { 40 } else { 20 };
            assert_eq!(output[header..], input[header..]);
            if v6 {
                assert_eq!(output[8..24], V6_PEER);
                assert_eq!(output[24..40], V6_LOCAL);
                let pseudo = (output.len() - 40) as u32 + u32::from(protocol);
                assert_eq!(finish(sum(&output[8..]) + pseudo), 0);
            } else {
                assert_eq!(output[12..16], V4_PEER);
                assert_eq!(output[16..20], V4_LOCAL);
                assert_eq!(finish(sum(&output[..20])), 0);
            }
        }
    }
}

#[test]
fn reflects_nothing_foreign_truncated_or_of_another_protocol() {
    for v6 in [false, true] {
        let packet = transport(v6, 17, 8);
        for length in 0..packet.len() {
            assert!(reply(&packet[..length]).is_none());
        }
        let mut foreign = packet.clone();
        foreign[if v6 { 39 } else { 19 }] = 3;
        if !v6 {
            checksum(&mut foreign[..20], 10, 0);
        }
        assert!(reply(&foreign).is_none());
        assert!(reply(&transport(v6, 47, 8)).is_none());
    }
}
