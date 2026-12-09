use super::plan::{slices, sni_host, Chunk};
use super::*;
use rand::{rngs::StdRng, SeedableRng};
use std::collections::BTreeSet;

/// Q1 over every byte: 8 for 144 of 256 values (9/16), 20 only for 0xff,
/// and every length the 22 captures show is reachable.
#[test]
fn q1_dcid_length_follows_neqo() {
    let lengths: Vec<usize> = (0..=255u8).map(dcid_len).collect();
    assert_eq!(lengths.iter().filter(|len| **len == 8).count(), 144);
    assert_eq!(lengths.iter().filter(|len| **len == 20).count(), 1);
    assert!(lengths.iter().all(|len| (8..=20).contains(len)));
    let reachable: BTreeSet<usize> = lengths.into_iter().collect();
    for captured in [8, 9, 10, 13, 15, 19, 20] {
        assert!(reachable.contains(&captured), "{captured}");
    }
    for _ in 0..64 {
        assert!((8..=20).contains(&initial_dcid().len()));
    }
}

/// Q2 over every byte pair: 1..=1024, 1..=32 for 225 of 256 values of the
/// second byte, and every captured first number is reachable.
#[test]
fn q2_first_packet_number_follows_neqo() {
    let mut small = 0usize;
    let mut reachable = BTreeSet::new();
    for r0 in 0..=255u8 {
        for r1 in 0..=255u8 {
            let pn = first_packet_number_from(r0, r1);
            assert!((1..=1024).contains(&pn));
            small += usize::from(pn <= 32);
            reachable.insert(pn);
        }
    }
    assert_eq!(small, 225 * 256);
    for captured in [2, 28, 595, 705, 738, 1005] {
        assert!(reachable.contains(&captured), "{captured}");
    }
    let mut rng = StdRng::seed_from_u64(7);
    for _ in 0..64 {
        assert!((1..=1024).contains(&first_packet_number(&mut rng)));
    }
}

/// A minimal ClientHello handshake message of `total` bytes carrying `name`
/// as its SNI host; the host starts at offset 56.
fn hello_with_sni(name: &[u8], total: usize) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend([0u8; 32]);
    body.push(0);
    body.extend([0, 2, 0x13, 0x01, 1, 0]);
    let mut sni = ((name.len() + 3) as u16).to_be_bytes().to_vec();
    sni.push(0);
    sni.extend((name.len() as u16).to_be_bytes());
    sni.extend(name);
    let mut extensions = vec![0, 0];
    extensions.extend((sni.len() as u16).to_be_bytes());
    extensions.extend(&sni);
    let fill = total - (4 + body.len() + 2 + extensions.len() + 4);
    extensions.extend([0xff, 0xfe]);
    extensions.extend((fill as u16).to_be_bytes());
    extensions.resize(extensions.len() + fill, 0);
    body.extend((extensions.len() as u16).to_be_bytes());
    body.extend(extensions);
    let mut message = vec![1];
    message.extend(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend(body);
    assert_eq!(message.len(), total);
    message
}

fn covered_once(len: usize, packets: &[Vec<Chunk>]) {
    let mut seen = vec![0u8; len];
    for (offset, size) in packets.iter().flatten() {
        for byte in &mut seen[*offset..offset + size] {
            *byte += 1;
        }
    }
    assert!(
        seen.iter().all(|count| *count == 1),
        "every byte exactly once"
    );
}

/// Q3 with SNI, the captured shape: 1898 bytes, a 23-byte name, about 1200
/// CRYPTO bytes per packet. limit = 1898 / 2 = 949; the first packet is the
/// last 949 bytes and then the head up to the middle of the name; the second
/// is the middle.
#[test]
fn q3_sni_slicing_matches_the_captured_layout() {
    let hello = hello_with_sni(b"abcdefghijklmnopqrstuvw", 1898);
    let sni = sni_host(&hello);
    assert_eq!(sni, Some((56, 23)));
    let packets = slices(hello.len(), sni, 1200);
    let mid = 56 + 11;
    assert_eq!(packets[0], vec![(1898 - 949, 949), (0, mid)]);
    assert_eq!(packets[1], vec![(mid, 1898 - 949 - mid)]);
    assert_eq!(packets.len(), 2);
    covered_once(hello.len(), &packets);
    for len in [300, 1200, 1201, 2500, 4000] {
        let hello = hello_with_sni(b"relay.test", len);
        let packets = slices(len, sni_host(&hello), 1200);
        covered_once(len, &packets);
        assert!(packets
            .iter()
            .all(|p| p.iter().map(|c| c.1).sum::<usize>() <= 1200));
    }
}

/// Q3 without SNI (an IP): in order, the packet limit per packet.
#[test]
fn q3_without_sni_is_in_order() {
    assert_eq!(
        slices(1834, None, 1210),
        vec![vec![(0, 1210)], vec![(1210, 624)]]
    );
    assert_eq!(sni_host(&[2, 0, 0, 0]), None);
}

/// CRYPTO frames (offset, length) of one packet payload; panics on any other
/// frame, so a PADDING byte (0x00) fails the decode.
fn crypto_frames(mut payload: &[u8]) -> Vec<Chunk> {
    fn varint(bytes: &mut &[u8]) -> usize {
        let len = 1 << (bytes[0] >> 6);
        let mut value = usize::from(bytes[0] & 0x3f);
        for byte in &bytes[1..len] {
            value = (value << 8) | usize::from(*byte);
        }
        *bytes = &bytes[len..];
        value
    }
    let mut frames = Vec::new();
    while !payload.is_empty() {
        assert_eq!(payload[0], 0x06, "only CRYPTO frames: {:02x}", payload[0]);
        payload = &payload[1..];
        let offset = varint(&mut payload);
        let len = varint(&mut payload);
        payload = &payload[len..];
        frames.push((offset, len));
    }
    frames
}

/// Runs the Q3 writer packet by packet with `max` bytes per packet until it
/// hands over; returns the CRYPTO chunks of each packet.
fn write_flight(hello: &[u8], max: usize) -> Vec<Vec<Chunk>> {
    use super::super::{FrameStats, SentFrames, SpaceId};
    let mut queue = std::collections::VecDeque::from([crate::frame::Crypto {
        offset: 0,
        data: bytes::Bytes::copy_from_slice(hello),
    }]);
    let mut flight = Flight::default();
    let mut stats = FrameStats::default();
    let mut packets = Vec::new();
    loop {
        let (mut buf, mut sent) = (Vec::new(), SentFrames::default());
        let handled = write_frames(
            Some(&mut flight),
            SpaceId::Initial,
            &mut queue,
            &mut buf,
            max,
            &mut stats,
            &mut sent,
        )
        .expect("the first flight is accepted");
        if !handled {
            assert!(!take_shaped(Some(&mut flight)));
            return packets;
        }
        assert!(flight.shaped());
        assert!(take_shaped(Some(&mut flight)));
        assert!(!take_shaped(Some(&mut flight)), "the mark is per packet");
        assert!(buf.len() <= max);
        packets.push(crypto_frames(&buf));
    }
}

/// Q3 writer: the packets carry exactly the planner's chunks, as CRYPTO
/// frames only (no PADDING), and then hand over to quinn's writer.
#[test]
fn q3_writer_follows_the_planner() {
    let hello = hello_with_sni(b"abcdefghijklmnopqrstuvw", 1898);
    let max = 1252 - 16 - 30;
    let written = write_flight(&hello, max);
    let planned = slices(hello.len(), sni_host(&hello), max - 10);
    assert_eq!(written, planned);
    assert_eq!(written.len(), 2);
    covered_once(hello.len(), &written);
}

/// A first packet the plan overfills (long name, small packets) is cut and
/// the rest moves to the next packet: every byte once, every packet fits.
#[test]
fn q3_writer_carries_an_overflow_to_the_next_packet() {
    let name = [b'n'; 200];
    let hello = hello_with_sni(&name, 1898);
    let written = write_flight(&hello, 600);
    covered_once(hello.len(), &written);
    let planned = slices(hello.len(), sni_host(&hello), 590);
    assert_eq!(written[0][0], planned[0][0], "the right part still leads");
    assert!(written.len() >= planned.len());
}

/// A first queue that is not one ClientHello from offset 0 is refused.
#[test]
fn q3_writer_refuses_an_unexpected_first_queue() {
    use super::super::{FrameStats, SentFrames, SpaceId};
    let frame = |offset: u64| crate::frame::Crypto {
        offset,
        data: bytes::Bytes::from_static(&[1, 0, 0, 0]),
    };
    for mut queue in [
        std::collections::VecDeque::from([frame(4)]),
        std::collections::VecDeque::from([frame(0), frame(4)]),
    ] {
        let result = write_frames(
            Some(&mut Flight::default()),
            SpaceId::Initial,
            &mut queue,
            &mut Vec::new(),
            1200,
            &mut FrameStats::default(),
            &mut SentFrames::default(),
        );
        assert_eq!(result, Err(()));
    }
    let mut queue = std::collections::VecDeque::from([frame(0)]);
    for (flight, space) in [
        (None, SpaceId::Initial),
        (Some(Flight::default()), SpaceId::Handshake),
    ] {
        let mut flight = flight;
        let handled = write_frames(
            flight.as_mut(),
            space,
            &mut queue,
            &mut Vec::new(),
            1200,
            &mut FrameStats::default(),
            &mut SentFrames::default(),
        );
        assert_eq!(handled, Ok(false), "not this writer's packet");
    }
}

#[test]
fn q3_zeros_after_the_packet() {
    let mut buf = vec![0xc3; 1252 + 300];
    zeros_after_packet(&mut buf, 1252, 2 * 1252);
    assert_eq!(buf.len(), 2 * 1252);
    assert!(buf[1252 + 300..].iter().all(|byte| *byte == 0));
    assert!(buf[1252..1252 + 300].iter().all(|byte| *byte == 0xc3));
    let mut short = vec![0xc3; 300];
    zeros_after_packet(&mut short, 0, 1200);
    assert_eq!(short.len(), 1200, "never past the datagram capacity");
}

/// Off: the same transport `Arc`. On: only the initial MTU becomes 1252.
#[test]
fn q3_transport_changes_only_the_initial_mtu() {
    let original = Arc::new(TransportConfig::default());
    assert!(Arc::ptr_eq(&original, &transport(original.clone(), false)));
    let firefox = transport(original.clone(), true);
    assert_eq!(firefox.initial_mtu, 1252);
    assert_eq!(firefox.min_mtu, original.min_mtu);
    assert_eq!(firefox.initial_rtt, original.initial_rtt);
    assert_eq!(firefox.max_idle_timeout, original.max_idle_timeout);
    assert_eq!(firefox.receive_window, original.receive_window);
}
