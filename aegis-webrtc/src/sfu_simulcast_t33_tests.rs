//! Реальные обезличенные структурные данные, не цель для битрейта/тайминга.
use super::*;

pub(super) fn reference() -> serde_json::Value {
    serde_json::from_str(include_str!("../tests/fixtures/d6-t33-structural-r2.json")).unwrap()
}

pub(super) fn hex(raw: &str) -> Vec<u8> {
    (0..raw.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
        .collect()
}

/// Эталон r4: q/h по 20 fps, f — 30 fps; общий frame clock идёт по самому
/// частому слою (f = 30), как в фактической r4-последовательности из 90 кадров.
#[cfg(feature = "sfu-media-vp8")]
pub(super) const R4_LAYER_FPS: [u16; 3] = [20, 20, 30];

/// Layout для r4: `layout()` с общим clock fps = максимуму per-layer rates.
#[cfg(feature = "sfu-media-vp8")]
pub(super) fn r4_layout() -> CandidateLayout {
    let mut layout = layout();
    layout.fps = *R4_LAYER_FPS.iter().max().unwrap();
    layout
}

pub(super) fn layout() -> CandidateLayout {
    let reference = reference();
    CandidateLayout {
        capture_sha256: reference["reference_sha256"].as_str().unwrap().to_owned(),
        mid: "1".to_owned(),
        fps: 20,
        payload_type: 96,
        rtx_payload_type: Some(97),
        extension_order: [4, 9, 10, 13],
        rtx_extension_order: vec![4, 13, 9, 11],
        layers: std::array::from_fn(|i| {
            let row = &reference["layers"][i];
            CandidateLayer {
                rid: row["rid"].as_str().unwrap().to_owned(),
                width: row["width"].as_u64().unwrap() as u16,
                height: row["height"].as_u64().unwrap() as u16,
                bitrate_kbps: 100, // Только test allocation, НЕ из fake-camera bitrate.
                dependency_structure: hex(row["structure"].as_str().unwrap()).try_into().unwrap(),
            }
        }),
    }
}

#[test]
fn t33_rid_offer_must_not_claim_sim_or_fid_ssrc_groups() {
    let candidate = layout();
    let offer = candidate
        .offer_fragment([11, 22, 33], [Some(44), Some(55), Some(66)])
        .unwrap();
    assert!(offer.contains("a=simulcast:send q;h;f\r\n"));
    assert!(
        !offer.contains("a=ssrc"),
        "t33 offer RID-based, не SIM/FID: {offer}"
    );
}

#[test]
fn t33_rtx_profile_depends_on_dd_length_not_one_session_boolean() {
    // Реальный layout должен поддерживать оба профиля в одной сессии.
    assert!(layout().validate().is_ok());
}

#[test]
fn t33_m2_cycle_uses_actual_layer_references_not_template_fdiffs() {
    let fixture = reference();
    let mut states: [L1T3Dependencies; 3] = std::array::from_fn(|_| L1T3Dependencies::default());
    for (i, state) in states.iter_mut().enumerate() {
        state.next(i as u64 + 1, true).unwrap();
    }
    for (position, expected) in fixture["equal_rate_cycle"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        for (layer, state) in states.iter_mut().enumerate() {
            let actual = state
                .next((4 + 3 * position + layer) as u64, false)
                .unwrap();
            assert_eq!(u64::from(actual.template), expected[0].as_u64().unwrap());
            assert_eq!(serde_json::to_value(&actual.fdiffs).unwrap(), expected[1]);
            assert!(actual.custom);
        }
    }
}

#[test]
fn t33_r4_all_90_frames_follow_variable_cadence_and_independent_pli_resets() {
    let fixture = reference();
    let mut states: [L1T3Dependencies; 3] = std::array::from_fn(|_| L1T3Dependencies::default());
    for row in fixture["r4_frames"].as_array().unwrap() {
        let layer = ["q", "h", "f"]
            .iter()
            .position(|v| Some(*v) == row[0].as_str())
            .unwrap();
        let actual = states[layer]
            .next(row[1].as_u64().unwrap(), row[4].as_bool().unwrap())
            .unwrap();
        assert_eq!(
            u64::from(actual.template),
            row[2].as_u64().unwrap(),
            "{row}"
        );
        if row[3].is_null() {
            assert!(!actual.custom, "{row}");
        } else {
            assert!(actual.custom);
            assert_eq!(
                serde_json::to_value(&actual.fdiffs).unwrap(),
                row[3],
                "{row}"
            );
        }
    }
}

#[test]
fn t33_partial_frame_clock_wrap_and_long_pause_never_alias_reference_history() {
    let mut clock = SharedClock::new(65535, 65535, 0, 30).unwrap();
    let first = clock.next_frame(9000).unwrap();
    let second = clock.next_frame(11970).unwrap();
    assert_eq!((first.frame_number, second.frame_number), (65535, 0));
    assert_eq!(second.serial() - first.serial(), 1);
    assert_eq!(second.timestamp, 11970);
    let mut state = L1T3Dependencies::default();
    assert!(state.next(first.serial(), false).is_err());
    state.next(first.serial(), true).unwrap();
    assert_eq!(state.next(second.serial(), false).unwrap().fdiffs, [1]);
    assert!(state.next(second.serial() + 65536, false).is_err());
    assert!(state.next(second.serial(), false).is_err());
}

#[cfg(feature = "sfu-media-vp8")]
fn keyframe(size: usize) -> Vec<u8> {
    let mut raw = vec![0; size];
    raw[3..6].copy_from_slice(&[0x9d, 1, 0x2a]);
    raw
}

#[cfg(feature = "sfu-media-vp8")]
fn tcc(packet: &rtc::rtp::Packet) -> u16 {
    let raw = packet.header.get_extension(4).unwrap();
    u16::from_be_bytes([raw[0], raw[1]])
}

#[cfg(feature = "sfu-media-vp8")]
#[test]
fn t33_actual_rr_report_blocks_switch_only_the_reported_primary_not_rtx() {
    use rtc::rtcp::{receiver_report::ReceiverReport, reception_report::ReceptionReport};
    use std::time::{Duration, Instant};
    let layout = layout();
    let primary = [11, 22, 33];
    let rtx = [Some(44), Some(55), Some(66)];
    let mut sender = CandidatePacketizer::new(
        &layout,
        primary,
        rtx,
        SharedClock::new(1, 1, 0, 20).unwrap(),
    )
    .unwrap();
    let key = keyframe(100);
    sender
        .packetize([&key, &key, &key], Duration::from_millis(50))
        .unwrap();
    let rr = |sender_ssrc, reported| {
        Box::new(ReceiverReport {
            ssrc: sender_ssrc,
            reports: vec![ReceptionReport {
                ssrc: reported,
                ..Default::default()
            }],
            ..Default::default()
        }) as Box<dyn rtc::rtcp::Packet>
    };
    assert_eq!(
        sender.observe_receiver_reports(&[rr(11, 44), rr(11, 999)]),
        0
    );
    assert_eq!(sender.observe_receiver_reports(&[rr(999, 11)]), 1);
    assert_eq!(sender.observe_receiver_reports(&[rr(999, 11)]), 0);
    let delta = [1; 100];
    let batch = sender
        .packetize([&delta, &delta, &delta], Duration::from_millis(50))
        .unwrap();
    assert_eq!(batch.packets[0].header.get_extension_ids(), [4, 13]);
    assert_eq!(batch.packets[1].header.get_extension_ids(), [4, 9, 10, 13]);
    assert_eq!(batch.packets[2].header.get_extension_ids(), [4, 9, 10, 13]);
    let mut cache = CandidateRtxCache::new(
        &layout,
        primary,
        rtx,
        [10, 20, 30],
        8,
        8192,
        Duration::from_secs(1),
    )
    .unwrap();
    let now = Instant::now();
    let packet = &batch.packets[0];
    cache.remember(packet.clone(), now).unwrap();
    let replay = sender
        .retransmit(&mut cache, 11, packet.header.sequence_number, now)
        .unwrap()
        .unwrap();
    assert_eq!(replay.header.get_extension_ids(), [4, 13, 9, 11]);
    assert_eq!(tcc(&replay), 7);
    let padding = sender.padding(&mut cache, 2, 9000).unwrap();
    assert_eq!(tcc(&padding), 8);
    assert!(padding.header.padding);
    assert!(padding.payload.is_empty());
    assert_eq!(padding.header.get_extension_ids(), [9, 11, 4]);
    assert!(padding.header.get_extension(13).is_none());
}

#[cfg(feature = "sfu-media-vp8")]
#[test]
fn t33_captured_extension_blocks_match_actual_rtp_marshalling() {
    use rtc::shared::marshal::{Marshal, Unmarshal};
    use std::time::{Duration, Instant};
    let layout = layout();
    let primary = [11, 22, 33];
    let rtx = [Some(44), Some(55), Some(66)];
    let fixture = reference();
    let examples = &fixture["example_ext_blocks"];
    let mut cache = CandidateRtxCache::new(
        &layout,
        primary,
        rtx,
        [10, 20, 30],
        8,
        8192,
        Duration::from_secs(1),
    )
    .unwrap();
    let mut sender = CandidatePacketizer::new(
        &layout,
        primary,
        rtx,
        SharedClock::new(1, 1, 0, 20).unwrap(),
    )
    .unwrap();
    let padding = sender.padding(&mut cache, 2, 0).unwrap();
    assert_eq!(
        &padding.header.marshal().unwrap()[16..],
        hex(examples["rtx_f_padding_only"].as_str().unwrap())
    );
    let mut raw = padding.marshal().unwrap();
    let roundtrip = rtc::rtp::Packet::unmarshal(&mut raw).unwrap();
    assert!(roundtrip.header.padding);
    assert!(roundtrip.payload.is_empty());
    let key = keyframe(100);
    let batch = sender
        .packetize_layers([Some(&key), None, None], 0, Duration::from_millis(50))
        .unwrap();
    assert_eq!(
        &batch.packets[0].header.marshal().unwrap()[16..],
        hex(examples["media_q_mid_rid_structure_two_byte"]
            .as_str()
            .unwrap())
    );
    let mut sender = CandidatePacketizer::new(
        &layout,
        primary,
        rtx,
        SharedClock::new(7, 56, 0, 20).unwrap(),
    )
    .unwrap();
    let key = keyframe(2000);
    let batch = sender
        .packetize_layers([None, None, Some(&key)], 0, Duration::from_millis(50))
        .unwrap();
    assert_eq!(batch.packets.len(), 2);
    let tail = &batch.packets[1];
    let now = Instant::now();
    cache.remember(tail.clone(), now).unwrap();
    let replay = sender
        .retransmit(&mut cache, 33, tail.header.sequence_number, now)
        .unwrap()
        .unwrap();
    assert_eq!(
        &replay.header.marshal().unwrap()[16..],
        hex(examples["rtx_f_payload"].as_str().unwrap())
    );
}

#[cfg(feature = "sfu-media-vp8")]
fn custom_fdiffs(dd: &[u8]) -> Option<Vec<u16>> {
    if matches!(dd.len(), 3 | 23) {
        return None;
    }
    let mut bit = 0;
    let mut read = |width: usize| {
        let mut value = 0u16;
        for _ in 0..width {
            value = (value << 1) | u16::from((dd[3 + bit / 8] >> (7 - bit % 8)) & 1);
            bit += 1;
        }
        value
    };
    assert_eq!(read(5), 2);
    let mut result = Vec::new();
    loop {
        let n = read(2);
        if n == 0 {
            break;
        }
        result.push(read(usize::from(n) * 4) + 1);
    }
    Some(result)
}

#[cfg(feature = "sfu-media-vp8")]
#[test]
fn t33_r4_all_90_dd_payloads_not_a_fixed_timestamp_or_three_frame_schedule() {
    use std::time::Duration;
    let fixture = reference();
    // r4: shared clock = 30 fps (слой f), q/h = 20 fps; clock и layout согласованы,
    // иначе CandidatePacketizer::new корректно отказывает Configuration.
    let layout = r4_layout();
    assert_eq!(layout.fps, 30);
    let mut sender = CandidatePacketizer::new(
        &layout,
        [11, 22, 33],
        [Some(44), Some(55), Some(66)],
        SharedClock::new(1, 1, 0, layout.fps).unwrap(),
    )
    .unwrap();
    let rows = fixture["r4_frames"].as_array().unwrap();
    assert_eq!(rows.len(), 90, "r4 fixture must carry all 90 frames");
    let mut checked = [0usize; 3];
    for row in rows {
        let layer = ["q", "h", "f"]
            .iter()
            .position(|v| Some(*v) == row[0].as_str())
            .unwrap();
        let key = row[4].as_bool().unwrap();
        let frame = if key { keyframe(100) } else { vec![1; 100] };
        let mut encoded = [None; 3];
        encoded[layer] = Some(frame.as_slice());
        // Caller timestamp deliberately unrelated to sample timing: structural test only.
        let batch = sender
            .packetize_layers(encoded, 12345, Duration::ZERO)
            .unwrap();
        assert_eq!(batch.packets.len(), 1);
        let packet = &batch.packets[0];
        let dd = packet.header.get_extension(13).unwrap();
        assert_eq!(
            u64::from(u16::from_be_bytes([dd[1], dd[2]])),
            row[1].as_u64().unwrap()
        );
        assert_eq!(u64::from(dd[0] & 63), row[2].as_u64().unwrap());
        assert_eq!(
            serde_json::to_value(custom_fdiffs(&dd)).unwrap(),
            row[3],
            "{row}"
        );
        assert_eq!(
            packet.header.extension_profile,
            if key { 0x1000 } else { 0xbede }
        );
        if key {
            assert_eq!(&dd[3..], &layout.layers[layer].dependency_structure[3..]);
        }
        checked[layer] += 1;
    }
    // Каждый из 90 DD payload реально прошёл через packetizer и все assert'ы.
    assert_eq!(checked.iter().sum::<usize>(), 90);
    assert!(checked.iter().all(|count| *count > 0), "{checked:?}");
}

#[cfg(feature = "sfu-media-vp8")]
#[test]
fn t33_rr_and_rtx_can_interleave_inside_an_already_planned_frame() {
    use rtc::rtcp::{receiver_report::ReceiverReport, reception_report::ReceptionReport};
    use std::time::{Duration, Instant};
    let layout = layout();
    let primary = [11, 22, 33];
    let rtx = [Some(44), Some(55), Some(66)];
    let mut sender = CandidatePacketizer::new(
        &layout,
        primary,
        rtx,
        SharedClock::new(1, 42, 0, 20).unwrap(),
    )
    .unwrap();
    let mut cache = CandidateRtxCache::new(
        &layout,
        primary,
        rtx,
        [100, 200, 300],
        8,
        16384,
        Duration::from_secs(1),
    )
    .unwrap();
    let key = keyframe(3000);
    let batch = sender
        .plan_layers([Some(&key), None, None], 0, Duration::from_millis(50))
        .unwrap();
    assert_eq!(batch.packets.len(), 3);
    let first = sender.emit_primary(batch.packets[0].clone()).unwrap();
    assert_eq!(tcc(&first), 42);
    assert_eq!(first.header.get_extension_ids(), [4, 9, 10, 13]);
    let now = Instant::now();
    cache.remember(first.clone(), now).unwrap();
    sender.observe_receiver_reports(&[Box::new(ReceiverReport {
        ssrc: 999,
        reports: vec![ReceptionReport {
            ssrc: 11,
            ..Default::default()
        }],
        ..Default::default()
    })]);
    let second = sender.emit_primary(batch.packets[1].clone()).unwrap();
    assert_eq!(tcc(&second), 43);
    assert_eq!(second.header.get_extension_ids(), [4, 13]);
    let replay = sender
        .retransmit(&mut cache, 11, first.header.sequence_number, now)
        .unwrap()
        .unwrap();
    assert_eq!(tcc(&replay), 44);
    assert_eq!(replay.header.extension_profile, 0x1000);
    let last = sender.emit_primary(batch.packets[2].clone()).unwrap();
    assert_eq!(tcc(&last), 45);
    assert_eq!(last.header.get_extension_ids(), [4, 13]);
}

#[cfg(feature = "sfu-media-vp8")]
#[test]
#[ignore = "coordinator-only local sender trace; no capture/network acceptance"]
fn dump_t33_normalized_sender_trace() {
    use rtc::rtcp::{receiver_report::ReceiverReport, reception_report::ReceptionReport};
    use rtc::shared::marshal::Marshal;
    use std::{
        io::Write,
        time::{Duration, Instant},
    };
    let path = std::path::PathBuf::from(
        std::env::var_os("AEGIS_D6_T33_TRACE").expect("new private trace path required"),
    );
    assert!(path.is_absolute());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0
        );
    }
    let layout = r4_layout();
    let primary = [11, 22, 33];
    let rtx = [Some(44), Some(55), Some(66)];
    let mut encoder = CandidateEncoders::new_with_rates(&layout, R4_LAYER_FPS).unwrap();
    let mut sender = CandidatePacketizer::new(
        &layout,
        primary,
        rtx,
        SharedClock::new(1, 1, 0, 30).unwrap(),
    )
    .unwrap();
    let mut cache = CandidateRtxCache::new(
        &layout,
        primary,
        rtx,
        [100, 200, 300],
        1024,
        4 * 1024 * 1024,
        Duration::from_secs(30),
    )
    .unwrap();
    let mut events = Vec::new();
    let mut reports = rtcp::CandidatePublisherRtcp::new(primary, 66).unwrap();
    let record = |packet: &rtc::rtp::Packet, events: &mut Vec<serde_json::Value>| {
        let label = if let Some(i) = primary
            .iter()
            .position(|value| *value == packet.header.ssrc)
        {
            format!("media.{}", layout.layers[i].rid)
        } else {
            let i = rtx
                .iter()
                .position(|value| *value == Some(packet.header.ssrc))
                .unwrap();
            format!("rtx.{}", layout.layers[i].rid)
        };
        let mut header = packet.header.marshal().unwrap().to_vec();
        header[8..12].fill(0);
        let mut event = serde_json::json!({"kind":"rtp","stream":label,"header":hex::encode(header),"payload_octets":packet.payload.len()});
        if packet.header.payload_type == 97 && !packet.header.padding {
            event["osn"] =
                serde_json::json!(u16::from_be_bytes([packet.payload[0], packet.payload[1]]));
        }
        events.push(event);
    };
    record(&sender.padding(&mut cache, 2, 0).unwrap(), &mut events);
    let (w, h) = (1280usize, 720usize);
    for tick in 0..18usize {
        let mut input = vec![128; w * h * 3 / 2];
        for y in 0..h {
            for x in 0..w {
                input[y * w + x] = ((x / 8 + y / 8 + tick * 7) % 256) as u8;
            }
        }
        let active = if tick % 3 == 1 {
            [false, false, true]
        } else {
            [true; 3]
        };
        let keys = if tick == 0 {
            [true; 3]
        } else {
            [false, tick == 9, false]
        };
        let encoded = encoder.encode_layers(&input, active, keys).unwrap();
        let batch = sender
            .plan_layers(
                std::array::from_fn(|i| encoded[i].as_deref()),
                tick as u32 * 3000,
                Duration::from_millis(33),
            )
            .unwrap();
        let mut first: [Option<rtc::rtp::Packet>; 3] = std::array::from_fn(|_| None);
        for planned in batch.packets {
            let packet = sender.emit_primary(planned).unwrap();
            let i = primary
                .iter()
                .position(|ssrc| *ssrc == packet.header.ssrc)
                .unwrap();
            if first[i].is_none() {
                first[i] = Some(packet.clone());
            }
            cache.remember(packet.clone(), Instant::now()).unwrap();
            reports
                .note_primary(packet.header.ssrc, packet.payload.len())
                .unwrap();
            record(&packet, &mut events);
        }
        if tick == 0 {
            for (i, packet) in first.iter().enumerate() {
                let packet = packet.as_ref().unwrap();
                let replay = sender
                    .retransmit(
                        &mut cache,
                        primary[i],
                        packet.header.sequence_number,
                        Instant::now(),
                    )
                    .unwrap()
                    .unwrap();
                record(&replay, &mut events);
            }
        }
        if tick == 2 || tick == 5 {
            let indices: Vec<usize> = if tick == 2 { vec![0] } else { vec![1, 2] };
            let rr = ReceiverReport {
                ssrc: 999,
                reports: indices
                    .iter()
                    .map(|i| ReceptionReport {
                        ssrc: primary[*i],
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            };
            sender.observe_receiver_reports(&[Box::new(rr)]);
            events.push(serde_json::json!({"kind":"rr","reports":indices.iter().map(|i|format!("media.{}",layout.layers[*i].rid)).collect::<Vec<_>>()}));
        }
    }
    let platform = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "macos-arm64"
    } else {
        "unsupported-for-macos-sdp"
    };
    let mut rrtr = vec![0x80, 207, 0, 4];
    rrtr.extend_from_slice(&66u32.to_be_bytes());
    rrtr.extend_from_slice(&[4, 0, 0, 2]);
    rrtr.extend_from_slice(&0x123456789abcdef0u64.to_be_bytes());
    reports.observe_rrtr(&rrtr, Duration::from_secs(1)).unwrap();
    let rtcp:Vec<_>=primary.iter().enumerate().map(|(i,ssrc)| {
        let mut raw=reports.compound_report(*ssrc,0x123456789abcdef0,54000,Duration::from_secs(2),"").unwrap();
        let mut offset=0;
        while offset<raw.len() {
            let size=(usize::from(u16::from_be_bytes([raw[offset+2],raw[offset+3]]))+1)*4;
            raw[offset+4..offset+8].fill(0);
            if raw[offset+1]==207 {raw[offset+12..offset+16].fill(0);}
            offset+=size;
        }
        serde_json::json!({"stream":format!("media.{}",layout.layers[i].rid),"raw":hex::encode(raw)})
    }).collect();
    let trace = serde_json::json!({"schema":"aegis.d6.t33.normalized_sender_trace.v1","qualified":false,
        "platform":platform,"witness":"local diagnostic, NOT independent capture",
        "offer_fragment":layout.offer_fragment(primary,rtx).unwrap(),
        "answer_extensions":reference::ANSWER_EXTENSIONS.iter().rev().collect::<Vec<_>>(),
        "answer_payload_types":reference::MACOS_ANSWER_PAYLOADS.iter().rev().collect::<Vec<_>>(),
        "answer_fixture_only":true,"rtcp_cname_choice":"explicit synthetic empty; t33 SDES remains inference",
        "rtcp":rtcp,"events":events});
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut out = options.open(path).unwrap();
    out.write_all(serde_json::to_string(&trace).unwrap().as_bytes())
        .unwrap();
    out.sync_all().unwrap();
}

#[cfg(feature = "sfu-media-vp8")]
#[test]
fn t33_short_rtx_descriptor_requires_one_byte_profile() {
    use std::time::{Duration, Instant};
    let candidate = layout();
    let primary = [11, 22, 33];
    let rtx = [Some(44), Some(55), Some(66)];
    let mut packetizer = CandidatePacketizer::new(
        &candidate,
        primary,
        rtx,
        SharedClock::new(1, 1, 0, 20).unwrap(),
    )
    .unwrap();
    let mut key = vec![0; 100];
    key[3..6].copy_from_slice(&[0x9d, 1, 0x2a]);
    packetizer
        .packetize([&key, &key, &key], Duration::from_millis(50))
        .unwrap();
    let delta = [1; 100];
    let batch = packetizer
        .packetize([&delta, &delta, &delta], Duration::from_millis(50))
        .unwrap();
    let now = Instant::now();
    let packet = &batch.packets[0];
    let mut cache = CandidateRtxCache::new(
        &candidate,
        primary,
        rtx,
        [10, 20, 30],
        4,
        8192,
        Duration::from_secs(1),
    )
    .unwrap();
    cache.remember(packet.clone(), now).unwrap();
    let replay = packetizer
        .retransmit(
            &mut cache,
            packet.header.ssrc,
            packet.header.sequence_number,
            now,
        )
        .unwrap()
        .unwrap();
    assert_eq!(replay.header.get_extension_ids(), [4, 13, 9, 11]);
    assert_eq!(replay.header.extension_profile, 0xbede);
}
