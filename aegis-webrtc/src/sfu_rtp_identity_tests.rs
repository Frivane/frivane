//! Синтетические проверки packetizer, не измеренный профиль Chrome.
use crate::sfu_rtp::{RtpStreamIdentity, Vp8RtpSender};
use std::time::Duration;

#[test]
fn explicit_mid_rid_reach_each_actual_packet_without_exceeding_mtu() {
    // Эти значения — synthetic fixture. Measured roster подключается отдельно.
    let identity = RtpStreamIdentity::new("video", "high", [4, 9, 10, 13]).unwrap();
    let mut sender = Vp8RtpSender::with_stream_identity(7, 96, identity).unwrap();
    let mut frame = vec![0u8; 14000];
    frame[3..6].copy_from_slice(&[0x9d, 0x01, 0x2a]);
    let paced = sender.packetize(&frame, Duration::from_millis(67)).unwrap();
    assert!(paced.packets.len() > 1);
    for packet in &paced.packets {
        assert_eq!(packet.header.get_extension(9).unwrap().as_ref(), b"video");
        assert_eq!(packet.header.get_extension(10).unwrap().as_ref(), b"high");
        assert_eq!(packet.header.get_extension_ids(), vec![4, 9, 10, 13]);
        let element_header = if packet.header.extension_profile == 0x1000 {
            2
        } else {
            1
        };
        let elements: usize = [4, 9, 10, 13]
            .iter()
            .map(|id| element_header + packet.header.get_extension(*id).unwrap().len())
            .sum();
        let block = 4 + elements.div_ceil(4) * 4;
        assert!(packet.payload.len() + 12 + block <= 1200);
    }
    assert!(paced.structure);
}

#[test]
fn invalid_identity_and_extension_order_refuse_before_packetization() {
    for (mid, rid) in [
        ("", "h"),
        ("v", ""),
        ("v\r\n", "h"),
        ("v", "h h"),
        ("0123456789abcdefg", "h"),
    ] {
        assert!(RtpStreamIdentity::new(mid, rid, [4, 9, 10, 13]).is_err());
    }
    assert!(RtpStreamIdentity::new("v", "h", [4, 9, 9, 13]).is_err());
    let identity = RtpStreamIdentity::new("v", "h", [9, 10, 4, 13]).unwrap();
    assert!(Vp8RtpSender::with_stream_identity(0, 96, identity.clone()).is_err());
    assert!(Vp8RtpSender::with_stream_identity(7, 35, identity).is_err());
}

#[test]
fn legacy_one_stream_does_not_gain_unmeasured_rid() {
    let mut sender = Vp8RtpSender::new(7, 96);
    let frame = [0, 0, 0, 0x9d, 0x01, 0x2a, 0, 0, 0, 0];
    let paced = sender.packetize(&frame, Duration::from_millis(67)).unwrap();
    assert!(paced.packets[0].header.get_extension(9).is_none());
    assert!(paced.packets[0].header.get_extension(10).is_none());
}

#[test]
fn public_packetizer_refuses_above_the_native_encoded_frame_bound() {
    let mut sender = Vp8RtpSender::new(7, 96);
    assert!(sender
        .packetize(&vec![0xa5; 1024 * 1024 + 1], Duration::ZERO)
        .is_err());
}
