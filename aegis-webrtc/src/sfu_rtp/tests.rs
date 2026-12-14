use super::*;
use rtc::rtp::codec::vp8::Vp8Packet;
use rtc::rtp::packetizer::{Depacketizer, Payloader};

fn sizes(frame: &PacedFrame) -> Vec<usize> {
    frame
        .packets
        .iter()
        .map(|packet| RTP_HEADER_BYTES + packet.payload.len())
        .collect()
}

fn roundtrip(frame: &PacedFrame) -> Vec<u8> {
    let mut out = Vec::new();
    let mut depacketizer = Vp8Packet::default();
    for packet in &frame.packets {
        let part = depacketizer.depacketize(&packet.payload).unwrap();
        out.extend_from_slice(&part);
    }
    out
}

#[test]
fn one_frame_is_split_evenly_and_paced_inside_its_interval() {
    let mut sender = Vp8RtpSender::new(0x1111_2222, 96);
    let media = vec![0xA5u8; 10_000];
    let interval = Duration::from_millis(66);
    let paced = sender.packetize(&media, interval).unwrap();
    let sizes = sizes(&paced);
    let span = sizes.iter().max().unwrap() - sizes.iter().min().unwrap();
    assert!(span <= 1, "packet sizes {sizes:?}");
    assert!(sizes.iter().all(|size| *size <= RTP_PACKET_BYTES));
    assert!(sizes.len() > 2, "{sizes:?}");
    assert_eq!(roundtrip(&paced), media);
    assert_eq!(paced.packets[0].payload[0] & 0x17, 0x10);
    assert!(paced.packets.last().unwrap().header.marker);
    assert!(paced
        .packets
        .iter()
        .rev()
        .skip(1)
        .all(|packet| !packet.header.marker));
    let last = *paced.offsets.last().unwrap();
    assert!(last > interval / 5, "burst, last offset {last:?}");
    assert!(
        last < interval,
        "paced past the frame, last offset {last:?}"
    );
    assert_eq!(paced.offsets[0], Duration::ZERO);
    let timestamp = paced.packets[0].header.timestamp;
    assert!(paced
        .packets
        .iter()
        .all(|packet| packet.header.timestamp == timestamp));
    let mut sequence = paced.packets[0].header.sequence_number;
    for packet in &paced.packets {
        assert_eq!(packet.header.sequence_number, sequence);
        sequence = sequence.wrapping_add(1);
    }
}

/// The bytes after the mandatory three, as Chrome 157 wrote them for each
/// custom-diff list in the capture (SSRC a9719ae5).
const CAPTURE_EXTENDED: [(&[u16], &[u8]); 5] = [
    (&[3], &[0x12, 0x40]),
    (&[6], &[0x12, 0xa0]),
    (&[12], &[0x13, 0x60]),
    (&[9, 3], &[0x13, 0x09, 0x00]),
    (&[12, 6], &[0x13, 0x6a, 0x80]),
];

fn keyframe(len: usize) -> Vec<u8> {
    let mut frame = vec![0u8; len];
    frame[3..6].copy_from_slice(&[0x9d, 0x01, 0x2a]);
    frame
}

fn cycle_bytes(fdiffs: &[u16]) -> &'static [u8] {
    CAPTURE_EXTENDED
        .iter()
        .find(|(diffs, _)| *diffs == fdiffs)
        .map(|(_, bytes)| *bytes)
        .expect("diff list seen in the capture")
}

/// Transport-cc and the dependency descriptor share the packet. A frame
/// that is not a refresh keyframe carries the next Chrome cycle entry on
/// every packet. The opening keyframe starts with the captured 23-byte
/// structure, and the rest of that frame is 3-byte template 0.
#[test]
fn publisher_packet_carries_transport_cc_and_dependency_descriptor() {
    use rtc::shared::marshal::{Marshal, MarshalSize};

    let mut sender = Vp8RtpSender::new(0x0102_0304, 96);
    sender.sequence = 0x0007;
    sender.timestamp = 0x1122_3344;
    sender.transport_sequence = 0x0001;
    let paced = sender
        .packetize(&[0xA5; 40], Duration::from_millis(66))
        .unwrap();
    assert_eq!(paced.packets.len(), 1);
    let header = &paced.packets[0].header;
    let raw = header.marshal().expect("header").to_vec();
    assert_eq!(&raw[12..14], &[0xbe, 0xde]);
    assert_eq!(
        header.get_extension(4).expect("twcc").as_ref(),
        &[0x00, 0x01]
    );
    assert!(!paced.structure);
    assert_eq!(
        header.get_extension(13).expect("dd").as_ref(),
        &[0xc5, 0x00, 0x01, 0x12, 0x40]
    );
    assert_eq!(header.get_extension_ids(), vec![4, 13]);
    assert_eq!(header.marshal_size(), raw.len());
    assert_eq!(
        header.marshal_size(),
        RTP_HEADER_BYTES + crate::chrome_rtp::CYCLE_EXTENSION_BLOCK_BYTES
    );
    assert!(header.marshal_size() + paced.packets[0].payload.len() <= RTP_PACKET_BYTES);

    let mut sender = Vp8RtpSender::new(1, 96);
    sender.transport_sequence = 0x0010;
    let paced = sender
        .packetize(&[0xA5; 10_000], Duration::from_millis(66))
        .unwrap();
    assert!(paced.packets.len() > 2, "{}", paced.packets.len());
    let twcc = |packet: &Packet| packet.header.get_extension(4).expect("twcc");
    assert_eq!(twcc(&paced.packets[0]).as_ref(), &[0x00, 0x10]);
    assert_eq!(twcc(&paced.packets[1]).as_ref(), &[0x00, 0x11]);
    let last = paced.packets.len() - 1;
    for (index, packet) in paced.packets.iter().enumerate() {
        assert!(packet.header.marshal_size() + packet.payload.len() <= RTP_PACKET_BYTES);
        assert_eq!(packet.header.get_extension_ids(), vec![4, 13]);
        let dd = packet.header.get_extension(13).expect("dd");
        let flags = if index == 0 {
            0x80
        } else if index == last {
            0x40
        } else {
            0x00
        };
        assert_eq!(dd.as_ref(), &[flags | 5, 0x00, 0x01, 0x12, 0x40]);
    }

    let mut sender = Vp8RtpSender::new(2, 96);
    let paced = sender
        .packetize(&keyframe(4_000), Duration::from_millis(66))
        .unwrap();
    assert!(paced.structure);
    assert!(paced.packets.len() > 1, "{}", paced.packets.len());
    assert_eq!(
        paced.packets[0]
            .header
            .get_extension(13)
            .expect("structure")
            .as_ref(),
        &[
            &[0x80, 0, 1][..],
            &crate::chrome_rtp::CHROME_KEYFRAME_DEPENDENCY_DESCRIPTOR[3..]
        ]
        .concat()
    );
    assert_eq!(
        &paced.packets[0].header.marshal().unwrap()[12..14],
        &[0x10, 0x00]
    );
    assert_eq!(paced.packets[0].header.get_extension_ids(), vec![4, 13]);
    for packet in &paced.packets[1..] {
        let rest = packet.header.get_extension(13).expect("template 0");
        assert_eq!(rest.len(), 3);
        assert_eq!(rest.as_ref()[0] & 0x3f, 0);
        assert_eq!(&rest.as_ref()[1..], &[0, 1]);
    }
}

#[test]
fn dd_frame_number_steps_by_three_across_both_wrap_boundaries() {
    let mut sender = Vp8RtpSender::new(1, 96);
    sender.picture_id = 0x7ff0;
    sender.dd_frame_number = 0x7ff0;
    let mut previous: Option<u16> = None;
    let mut expected = 0x7ff0u16;
    // 0x2b00 frames of 3 cross 0xffff once; the picture id wraps after 16.
    for _ in 0..0x2b00u32 {
        let paced = sender.packetize(&[0xa5; 8], Duration::ZERO).unwrap();
        let dd = paced.packets[0].header.get_extension(13).unwrap();
        let number = u16::from_be_bytes([dd[1], dd[2]]);
        assert_eq!(number, expected);
        if let Some(previous) = previous {
            assert_eq!(number.wrapping_sub(previous), 3);
        }
        previous = Some(number);
        expected = expected.wrapping_add(3);
    }
    assert!(expected < 0x7ff0, "the counter wrapped past 0xffff");
}

/// Replays Chrome 157's 1280x720 simulcast stream from the t33 capture
/// against LiveKit 1.13.9 (SSRC a9719ae5): 285 frames, structure
/// keyframes at frames 0 and 21 (the second after a keyframe request),
/// frame numbers stepping by 3. The per-frame (template, custom diffs)
/// counts, the first-packet descriptor lengths and the structure count
/// must equal the capture's. The packet bytes after the mandatory three
/// must be the captured ones. Fillers take cycle slots like data frames.
#[test]
fn descriptor_distributions_match_the_chrome_157_capture() {
    const FRAMES: usize = 285;
    const STRUCTURE_AT: [usize; 2] = [0, 21];
    const CYCLE_COUNTS: [((u8, &[u16]), usize); 6] = [
        ((5, &[3]), 107),
        ((3, &[6]), 36),
        ((2, &[12]), 36),
        ((5, &[9, 3]), 35),
        ((4, &[12, 6]), 35),
        ((0, &[12]), 34),
    ];
    const FIRST_PACKET_LENGTHS: [(usize, usize); 3] = [(5, 213), (6, 70), (23, 2)];

    let mut sender = Vp8RtpSender::new(0xa971_9ae5, 96);
    let mut structure_at = Vec::new();
    let mut cycle: Vec<((u8, Vec<u16>), usize)> = Vec::new();
    let mut lengths = std::collections::BTreeMap::new();
    let mut previous_number: Option<u16> = None;
    for index in 0..FRAMES {
        if index == STRUCTURE_AT[1] {
            sender.request_structure();
        }
        let filler = index % 5 == 2 && !STRUCTURE_AT.contains(&index);
        let frame = if filler {
            vec![0xA5; 300]
        } else {
            keyframe(1_500 + 700 * (index % 4))
        };
        let paced = sender.packetize(&frame, Duration::ZERO).unwrap();
        let first = paced.packets[0].header.get_extension(13).unwrap();
        *lengths.entry(first.len()).or_insert(0usize) += 1;
        let number = u16::from_be_bytes([first[1], first[2]]);
        if let Some(previous) = previous_number {
            assert_eq!(number.wrapping_sub(previous), 3, "frame {index}");
        }
        previous_number = Some(number);
        if paced.structure {
            structure_at.push(index);
            assert_eq!(first[0] & 0x3f, 0);
            assert_eq!(
                &first[3..],
                &crate::chrome_rtp::CHROME_KEYFRAME_DEPENDENCY_DESCRIPTOR[3..]
            );
            for packet in &paced.packets[1..] {
                let tail = packet.header.get_extension(13).unwrap();
                assert_eq!(&tail[..], &[tail[0] & 0xc0, first[1], first[2]]);
            }
            continue;
        }
        let template = first[0] & 0x3f;
        let fdiffs = CAPTURE_EXTENDED
            .iter()
            .find(|(_, bytes)| *bytes == &first[3..])
            .map(|(diffs, _)| diffs.to_vec())
            .unwrap_or_else(|| panic!("frame {index}: {:02x?} is not a captured form", &first[..]));
        assert_eq!(&first[3..], cycle_bytes(&fdiffs));
        for packet in &paced.packets {
            let dd = packet.header.get_extension(13).unwrap();
            assert_eq!(dd[0] & 0x3f, template);
            assert_eq!(&dd[1..], &first[1..]);
        }
        match cycle
            .iter_mut()
            .find(|(key, _)| *key == (template, fdiffs.clone()))
        {
            Some((_, count)) => *count += 1,
            None => cycle.push(((template, fdiffs), 1)),
        }
    }
    assert_eq!(structure_at, STRUCTURE_AT);
    let expected: Vec<((u8, Vec<u16>), usize)> = CYCLE_COUNTS
        .iter()
        .map(|((template, diffs), count)| ((*template, diffs.to_vec()), *count))
        .collect();
    let mut actual = cycle;
    actual.sort();
    let mut wanted = expected;
    wanted.sort();
    assert_eq!(actual, wanted);
    assert_eq!(
        lengths.into_iter().collect::<Vec<_>>(),
        FIRST_PACKET_LENGTHS.to_vec()
    );
}

/// The structure rides only the opening keyframe and the keyframe after a
/// picture-loss request. A filler does not consume the request, and the
/// cycle restarts after each structure keyframe.
#[test]
fn structure_rides_only_the_opening_keyframe_and_picture_loss() {
    let mut held = Vp8RtpSender::new(1, 96);
    let opening = held.packetize(&keyframe(4_000), Duration::ZERO).unwrap();
    assert!(opening.structure);
    held.request_structure();
    let filler = held.packetize(&[0xA5; 40], Duration::ZERO).unwrap();
    assert!(!filler.structure);
    assert!(held.structure_requested());
    let held_key = held.packetize(&keyframe(4_000), Duration::ZERO).unwrap();
    assert!(held_key.structure);
    assert!(!held.structure_requested());

    let mut sender = Vp8RtpSender::new(1, 96);
    let mut structure_at = Vec::new();
    let mut templates = Vec::new();
    for index in 0..24usize {
        if index == 13 {
            sender.request_structure();
        }
        let paced = sender.packetize(&keyframe(4_000), Duration::ZERO).unwrap();
        assert!(paced.packets.len() > 1);
        if paced.structure {
            structure_at.push(index);
        }
        templates.push(paced.packets[0].header.get_extension(13).unwrap()[0] & 0x3f);
    }
    assert_eq!(structure_at, vec![0, 13]);
    assert_eq!(
        templates,
        vec![0, 5, 3, 5, 2, 5, 4, 5, 0, 5, 3, 5, 2, 0, 5, 3, 5, 2, 5, 4, 5, 0, 5, 3]
    );
}

#[test]
fn extension_reservation_is_per_packet_and_uses_the_full_mtu() {
    use crate::chrome_rtp::{
        CYCLE_EXTENSION_BLOCK_BYTES, KEYFRAME_TAIL_EXTENSION_BLOCK_BYTES,
        STRUCTURE_EXTENSION_BLOCK_BYTES,
    };
    use rtc::shared::marshal::MarshalSize;
    // A structure keyframe: 36 bytes on packet zero, 12 on the rest.
    let mut sender = Vp8RtpSender::new(1, 96);
    let mut frame = vec![
        0xa5;
        2 * (1200 - 12 - KEYFRAME_TAIL_EXTENSION_BLOCK_BYTES - 3)
            - (STRUCTURE_EXTENSION_BLOCK_BYTES
                - KEYFRAME_TAIL_EXTENSION_BLOCK_BYTES)
    ];
    frame[0] = 0;
    frame[3..6].copy_from_slice(&[0x9d, 0x01, 0x2a]);
    let paced = sender.packetize(&frame, Duration::ZERO).unwrap();
    assert!(paced.structure);
    assert_eq!(paced.packets.len(), 2);
    for packet in paced.packets {
        assert_eq!(packet.marshal_size(), RTP_PACKET_BYTES);
    }
    // A cycle frame: 16 bytes on every packet.
    let frame = vec![0xa5; 2 * (1200 - 12 - CYCLE_EXTENSION_BLOCK_BYTES - 3)];
    let paced = sender.packetize(&frame, Duration::ZERO).unwrap();
    assert!(!paced.structure);
    assert_eq!(paced.packets.len(), 2);
    for packet in paced.packets {
        assert_eq!(packet.marshal_size(), RTP_PACKET_BYTES);
    }
}

#[test]
fn a_single_packet_frame_is_not_delayed() {
    let mut sender = Vp8RtpSender::new(7, 96);
    let media = vec![0x11u8; 40];
    let paced = sender.packetize(&media, Duration::from_millis(66)).unwrap();
    assert_eq!(paced.packets.len(), 1);
    assert_eq!(paced.offsets, vec![Duration::ZERO]);
    assert!(paced.packets[0].header.marker);
    assert_eq!(roundtrip(&paced), media);
}

#[test]
fn picture_id_width_stays_constant_inside_one_frame() {
    let mut sender = Vp8RtpSender::new(9, 96);
    sender.picture_id = 127;
    let narrow = sender
        .packetize(&vec![0x22; 8_000], Duration::from_millis(66))
        .unwrap();
    let wide = sender
        .packetize(&vec![0x33; 8_000], Duration::from_millis(66))
        .unwrap();
    for frame in [&narrow, &wide] {
        let span = {
            let sizes = sizes(frame);
            sizes.iter().max().unwrap() - sizes.iter().min().unwrap()
        };
        assert!(span <= 1, "{span}");
        assert_eq!(roundtrip(frame).len(), 8_000);
    }
    assert!(narrow.packets[0].payload.len() != wide.packets[0].payload.len());
}

/// The stock payloader, measured the same way: full MTU packets and a
/// short tail, all available at once. This is the contract the sender
/// above replaces; it fails if pointed at `Vp8Payloader`.
#[test]
fn stock_payloader_leaves_a_short_tail_and_no_schedule() {
    let mut payloader = rtc::rtp::codec::vp8::Vp8Payloader::default();
    payloader.enable_picture_id = true;
    let payloads = payloader
        .payload(MAX_PAYLOAD, &Bytes::from(vec![0xA5u8; 10_000]))
        .unwrap();
    let sizes: Vec<usize> = payloads
        .iter()
        .map(|payload| RTP_HEADER_BYTES + payload.len())
        .collect();
    let span = sizes.iter().max().unwrap() - sizes.iter().min().unwrap();
    assert!(
        span > 400,
        "the stock tail this change removes was {sizes:?}"
    );
    assert_eq!(*sizes.iter().max().unwrap(), RTP_PACKET_BYTES);
}

/// The wait between packets is a select arm. A byte moving the other way
/// is read in that gap; it does not sit behind the rest of the frame.
#[tokio::test(start_paused = true)]
async fn a_reverse_read_runs_during_the_pace_gap() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut writer, mut reader) = tokio::io::duplex(64);
    let mut pace = PaceQueue::new();
    pace.push_scheduled(&[Duration::ZERO, Duration::from_millis(20)], [(), ()])
        .unwrap();
    let mut delayed = Box::pin(async move {
        tokio::time::sleep(Duration::from_millis(5)).await;
        writer.write_all(&[9u8]).await.unwrap();
    });
    let mut buf = [0u8; 1];
    let mut saw = None;
    let mut delay_done = false;
    let start = tokio::time::Instant::now();
    while saw.is_none() || !pace.is_empty() {
        let due = pace.next_due();
        let pace_at = due.unwrap_or_else(tokio::time::Instant::now);
        tokio::select! {
            biased;
            _ = &mut delayed, if !delay_done => {
                delay_done = true;
            }
            read = reader.read(&mut buf), if saw.is_none() => {
                assert_eq!(read.unwrap(), 1);
                saw = Some(start.elapsed());
            }
            _ = tokio::time::sleep_until(pace_at), if due.is_some() => {
                assert!(pace.pop_due().is_some());
            }
        }
        assert!(
            start.elapsed() <= Duration::from_millis(20),
            "reverse byte waited out the frame"
        );
    }
    let saw = saw.expect("reverse byte");
    assert!(
        saw <= Duration::from_millis(5),
        "reverse byte waited {saw:?}"
    );
    assert!(start.elapsed() >= Duration::from_millis(20));
}
