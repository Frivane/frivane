use super::*;
use crate::sfu_simulcast::tests::synthetic_layout;

fn decoded_luma(decoder: &mut vpx_rs::Decoder, raw: &[u8]) -> Vec<u8> {
    let mut result = None;
    for image in decoder.decode(raw).unwrap() {
        assert!(result.is_none());
        let vpx_rs::DecodedImageData::Data8b(data) = image.data() else {
            panic!("I420 expected")
        };
        let planes = data.planes();
        let width = image.width() as usize;
        let height = image.height() as usize;
        let mut y = Vec::with_capacity(width * height);
        for row in 0..height {
            y.extend_from_slice(
                &planes.y[row * planes.y_stride()..row * planes.y_stride() + width],
            );
        }
        result = Some(y);
    }
    result.unwrap()
}

#[test]
fn t33_temporal_layers_are_real_decodable_substreams_not_only_dd_labels() {
    let layout = synthetic_layout();
    let mut encoders = CandidateEncoders::new(&layout).unwrap();
    let high = &layout.layers[2];
    let (w, h) = (usize::from(high.width), usize::from(high.height));
    let mut encoded: [Vec<Vec<u8>>; 3] = std::array::from_fn(|_| Vec::new());
    for picture in 0..25usize {
        let mut input = vec![128; w * h * 3 / 2];
        for y in 0..h {
            for x in 0..w {
                input[y * w + x] =
                    ((x * 13 + y * 7 + picture * 37 + ((x / 8 + picture) % 7) * 29) % 256) as u8;
            }
        }
        let frames = encoders.encode_i420(&input, picture == 0).unwrap();
        for (layer, frame) in frames.into_iter().enumerate() {
            encoded[layer].push(frame);
        }
    }
    for (layer, frames) in encoded.iter().enumerate() {
        let item = &layout.layers[layer];
        let new_decoder = || {
            let mut cfg = vpx_rs::DecoderConfig::new(
                vpx_rs::dec::CodecId::VP8,
                u32::from(item.width),
                u32::from(item.height),
            );
            cfg.threads = 1;
            vpx_rs::Decoder::new(cfg).unwrap()
        };
        let mut full = new_decoder();
        let mut base = new_decoder();
        let mut middle = new_decoder();
        for (i, frame) in frames.iter().enumerate() {
            let temporal = if i == 0 {
                0
            } else {
                crate::sfu_simulcast::L1T3_REFERENCES[(i - 1) % 8].1
            };
            let expected = decoded_luma(&mut full, frame);
            if temporal == 0 {
                assert_eq!(
                    decoded_luma(&mut base, frame),
                    expected,
                    "layer{layer}/frame{i} T0"
                );
            }
            if temporal <= 1 {
                assert_eq!(
                    decoded_luma(&mut middle, frame),
                    expected,
                    "layer{layer}/frame{i} T0+T1"
                );
            }
        }
    }
}

#[test]
fn three_real_encoders_produce_the_declared_dimensions_not_cloned_frames() {
    let layout = synthetic_layout();
    let mut encoders = CandidateEncoders::new(&layout).unwrap();
    let high = &layout.layers[2];
    let input = vec![128; usize::from(high.width) * usize::from(high.height) * 3 / 2];
    assert!(encoders.encode_i420(&input, false).is_err());
    let frames = encoders.encode_i420(&input, true).unwrap();
    for (frame, layer) in frames.iter().zip(&layout.layers) {
        assert!(crate::sfu_vp8::Vp8GridCodec::is_keyframe(frame));
        assert_eq!(
            u16::from_le_bytes([frame[6], frame[7]]) & 0x3fff,
            layer.width
        );
        assert_eq!(
            u16::from_le_bytes([frame[8], frame[9]]) & 0x3fff,
            layer.height
        );
    }
    assert_ne!(frames[0], frames[1]);
    assert_ne!(frames[1], frames[2]);
}

#[test]
fn t33_encoder_supports_partial_layers_and_a_single_layer_pli() {
    let layout = synthetic_layout();
    let mut enc = CandidateEncoders::new_with_rates(&layout, [20, 20, 30]).unwrap();
    let high = &layout.layers[2];
    let input = vec![128; usize::from(high.width) * usize::from(high.height) * 3 / 2];
    let q = enc
        .encode_layers(&input, [true, false, false], [true, false, false])
        .unwrap();
    assert!(q[0].is_some() && q[1].is_none() && q[2].is_none());
    assert!(enc
        .encode_layers(&input, [false, true, false], [false, false, false])
        .is_err());
    let hf = enc
        .encode_layers(&input, [false, true, true], [false, true, true])
        .unwrap();
    assert!(hf[0].is_none() && hf[1].is_some() && hf[2].is_some());
    let frames = enc
        .encode_layers(&input, [true, true, true], [false, true, false])
        .unwrap();
    assert!(!crate::sfu_vp8::Vp8GridCodec::is_keyframe(
        frames[0].as_ref().unwrap()
    ));
    assert!(crate::sfu_vp8::Vp8GridCodec::is_keyframe(
        frames[1].as_ref().unwrap()
    ));
    assert!(!crate::sfu_vp8::Vp8GridCodec::is_keyframe(
        frames[2].as_ref().unwrap()
    ));
}

#[test]
fn packet_scheduler_and_rtx_share_one_transport_clock_and_preserve_osn() {
    let layout = synthetic_layout();
    let primary = [11, 22, 33];
    let rtx = [Some(44), Some(55), Some(66)];
    let mut sender = CandidatePacketizer::new(
        &layout,
        primary,
        rtx,
        SharedClock::new(65534, 100, 1234, layout.fps).unwrap(),
    )
    .unwrap();
    let mut frame = vec![0; 5000];
    frame[3..6].copy_from_slice(&[0x9d, 1, 0x2a]);
    assert!(sender
        .packetize([&[], &frame, &frame], Duration::ZERO)
        .is_err());
    let batch = sender
        .packetize([&frame, &frame, &frame], Duration::from_millis(17))
        .unwrap();
    assert!(batch.offsets.windows(2).all(|w| w[0] <= w[1]));
    for (index, packet) in batch.packets.iter().enumerate() {
        assert!(packet_bytes(packet).unwrap() <= 1200);
        assert_eq!(packet.header.timestamp, 1234);
        let tcc = packet.header.get_extension(4).unwrap();
        assert_eq!(u16::from_be_bytes([tcc[0], tcc[1]]), 100 + index as u16);
        let layer = primary
            .iter()
            .position(|ssrc| *ssrc == packet.header.ssrc)
            .unwrap();
        let dd = packet.header.get_extension(13).unwrap();
        assert_eq!(
            u16::from_be_bytes([dd[1], dd[2]]),
            65534u16.wrapping_add(layer as u16)
        );
    }
    let now = Instant::now();
    let mut cache = CandidateRtxCache::new(
        &layout,
        primary,
        rtx,
        [500, 600, 700],
        1,
        4096,
        Duration::from_secs(1),
    )
    .unwrap();
    let original = &batch.packets[0];
    cache.remember(original.clone(), now).unwrap();
    let replay = sender
        .retransmit(
            &mut cache,
            original.header.ssrc,
            original.header.sequence_number,
            now,
        )
        .unwrap()
        .unwrap();
    assert_eq!(replay.header.ssrc, 44);
    assert_eq!(replay.header.payload_type, 111);
    assert_eq!(replay.header.sequence_number, 500);
    assert_eq!(
        &replay.payload[..2],
        &original.header.sequence_number.to_be_bytes()
    );
    assert_eq!(&replay.payload[2..], original.payload.as_ref());
    assert!(replay.header.get_extension(10).is_none());
    assert_eq!(
        replay.header.get_extension(11).unwrap().as_ref(),
        b"fixture0"
    );
    let tcc = replay.header.get_extension(4).unwrap();
    assert_eq!(
        u16::from_be_bytes([tcc[0], tcc[1]]),
        100 + batch.packets.len() as u16
    );
    assert!(packet_bytes(&replay).unwrap() <= 1200);
    assert!(sender
        .retransmit(
            &mut cache,
            original.header.ssrc,
            original.header.sequence_number,
            now + Duration::from_secs(2)
        )
        .unwrap()
        .is_none());
    cache.remember(batch.packets[1].clone(), now).unwrap();
    assert!(sender
        .retransmit(
            &mut cache,
            original.header.ssrc,
            original.header.sequence_number,
            now
        )
        .unwrap()
        .is_none());
}
