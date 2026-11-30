//! Bounded native VP8 media adapter for the broker-owned SFU pixel grid.
//!
//! This module requires the explicit `sfu-media-vp8` feature and libvpx.
//! It does not admit a public SFU route or change `UnsupportedSfu`.

use crate::sfu_media::{
    MediaError, PixelGrid, FRAME_HEIGHT, FRAME_WIDTH, LEVEL_HI, LEVEL_LO, LUMA_BYTES, WIRE,
};
use std::num::NonZero;
use vpx_rs::{
    dec::CodecId as DecoderCodec,
    enc::{CodecId as EncoderCodec, KeyFrameMode},
    DecodedImageData, Decoder, DecoderConfig, Encoder, EncoderConfig, EncoderFrameFlags,
    EncodingDeadline, ImageFormat, Packet, RateControl, Timebase, YUVImageData,
};

const YUV_BYTES: usize = LUMA_BYTES * 3 / 2;
const MAX_FRAME: usize = 1024 * 1024;
/// Far below what any frame costs, so rate control always runs at the
/// coarsest quantiser. A frame's size then follows its content alone and
/// [`crate::sfu_media::CallShaper`] sets it by how much it puts in; a target
/// near the real bitrate would let an idle spell bank budget and make the
/// next keyframe much larger (the first frame of the old 1.2 Mbit/s target
/// was 36 KB). The grid levels are chosen for this quantiser.
const RATE_CONTROL_KBPS: u32 = 100;
const MACROBLOCKS_X: usize = FRAME_WIDTH / 16;
const MACROBLOCKS_Y: usize = FRAME_HEIGHT / 16;
/// Inter-frame cost model for camera fillers, learned from frames sent.
const FILLER_BASE: f64 = 300.0;
const FILLER_PER_MACROBLOCK: f64 = 7.0;

/// A fresh instance is owned by exactly one role and one LiveKit track.
/// The caller must retain this instance for the full session; decoder state
/// must not be reset to accept a retransmission as a new authenticated frame.
pub struct Vp8GridCodec {
    encoder: Encoder<u8>,
    decoder: Decoder,
    next_pts: i64,
    /// The last picture given to the encoder; fillers change part of it.
    yuv: Vec<u8>,
    keyed: bool,
    filler_cost: f64,
}

impl Vp8GridCodec {
    pub fn new() -> Result<Self, MediaError> {
        let mut enc = EncoderConfig::<u8>::new(
            EncoderCodec::VP8,
            FRAME_WIDTH as u32,
            FRAME_HEIGHT as u32,
            Timebase {
                num: NonZero::new(1).ok_or(MediaError::Frame)?,
                den: NonZero::new(15).ok_or(MediaError::Frame)?,
            },
            RateControl::ConstantBitRate(RATE_CONTROL_KBPS),
        )
        .map_err(|_| MediaError::Frame)?;
        enc.threads = 1;
        enc.lag_in_frames = 0;
        // Only a sealed wire is a keyframe; the receiver relies on it.
        enc.kf_mode = KeyFrameMode::Disabled;
        enc.rc_dropframe_thresh = 0;
        let mut encoder = Encoder::new(enc).map_err(|_| MediaError::Frame)?;
        encoder
            .codec_control_set(vpx_rs::enc::ctrl::EncoderControlSet::CpuUsed(4))
            .map_err(|_| MediaError::Frame)?;
        let mut dec =
            DecoderConfig::new(DecoderCodec::VP8, FRAME_WIDTH as u32, FRAME_HEIGHT as u32);
        dec.threads = 1;
        let mut yuv = vec![128u8; YUV_BYTES];
        yuv[..LUMA_BYTES].fill(LEVEL_LO);
        Ok(Self {
            encoder,
            decoder: Decoder::new(dec).map_err(|_| MediaError::Frame)?,
            next_pts: 0,
            yuv,
            keyed: false,
            filler_cost: FILLER_PER_MACROBLOCK,
        })
    }

    /// Encode one sealed frame as one VP8 keyframe. Refuse buffered or
    /// multiple output so a caller cannot misbind RTP timestamps to nonces.
    /// Every call paints with a fresh whitening seed, so a retransmission is
    /// a different picture of the same AEAD wire.
    pub fn encode_wire(&mut self, wire: &[u8; WIRE]) -> Result<Vec<u8>, MediaError> {
        PixelGrid::paint(wire, rand::random(), &mut self.yuv[..LUMA_BYTES])?;
        // A lost media frame must not make a later AEAD sequence
        // undecodable through VP8 inter-frame prediction.
        let encoded = self.encode(EncoderFrameFlags::FORCE_KF, true)?;
        self.keyed = true;
        Ok(encoded)
    }

    /// Encode one camera filler of about `target` bytes: the last picture
    /// with some macroblocks changed, as a VP8 inter frame. It carries no
    /// wire. Refused before the first keyframe, and refused if the encoder
    /// would make it a keyframe, which a receiver would treat as a damaged
    /// sealed frame.
    pub fn encode_filler(&mut self, target: usize) -> Result<Vec<u8>, MediaError> {
        if !self.keyed {
            return Err(MediaError::Frame);
        }
        let blocks = ((target as f64 - FILLER_BASE) / self.filler_cost)
            .round()
            .clamp(1.0, (MACROBLOCKS_X * MACROBLOCKS_Y) as f64) as usize;
        let mut cells = [0u8; 2];
        for _ in 0..blocks {
            let at = rand::random::<u32>() as usize % (MACROBLOCKS_X * MACROBLOCKS_Y);
            let (mx, my) = (at % MACROBLOCKS_X, at / MACROBLOCKS_X);
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut cells);
            for cell in 0..16 {
                let value = if (cells[cell / 8] >> (cell % 8)) & 1 == 1 {
                    LEVEL_HI
                } else {
                    LEVEL_LO
                };
                let y0 = my * 16 + (cell / 4) * 4;
                let x0 = mx * 16 + (cell % 4) * 4;
                for y in y0..y0 + 4 {
                    self.yuv[y * FRAME_WIDTH + x0..y * FRAME_WIDTH + x0 + 4].fill(value);
                }
            }
        }
        let encoded = self.encode(EncoderFrameFlags::empty(), false)?;
        let observed = (encoded.len() as f64 - FILLER_BASE) / blocks as f64;
        self.filler_cost = (0.8 * self.filler_cost + 0.2 * observed).clamp(2.0, 64.0);
        Ok(encoded)
    }

    fn encode(&mut self, flags: EncoderFrameFlags, key: bool) -> Result<Vec<u8>, MediaError> {
        let image =
            YUVImageData::from_raw_data(ImageFormat::I420, FRAME_WIDTH, FRAME_HEIGHT, &self.yuv)
                .map_err(|_| MediaError::Frame)?;
        let packets = self
            .encoder
            .encode(self.next_pts, 1, image, EncodingDeadline::Realtime, flags)
            .map_err(|_| MediaError::Frame)?;
        self.next_pts = self.next_pts.checked_add(1).ok_or(MediaError::Sequence)?;
        let mut out = None;
        for packet in packets {
            if let Packet::CompressedFrame(frame) = packet {
                if out.is_some()
                    || frame.data.is_empty()
                    || frame.data.len() > MAX_FRAME
                    || frame.flags.is_key != key
                    || Self::is_keyframe(&frame.data) != key
                {
                    return Err(MediaError::Frame);
                }
                out = Some(frame.data);
            }
        }
        out.ok_or(MediaError::Frame)
    }

    /// A valid VP8 keyframe whose picture holds no grid: what a receiver
    /// sees when codec or path damage breaks the grid CRC.
    #[cfg(test)]
    pub(crate) fn blank_keyframe(&mut self) -> Result<Vec<u8>, MediaError> {
        self.yuv[..LUMA_BYTES].fill(LEVEL_LO);
        let encoded = self.encode(EncoderFrameFlags::FORCE_KF, true)?;
        self.keyed = true;
        Ok(encoded)
    }

    /// A VP8 keyframe (RFC 6386 §9.1): key bit clear and the start code.
    /// Only keyframes carry a sealed wire; an inter frame is a camera filler.
    pub fn is_keyframe(encoded: &[u8]) -> bool {
        encoded.len() >= 10 && encoded[0] & 1 == 0 && encoded[3..6] == [0x9d, 0x01, 0x2a]
    }

    /// Decode exactly one qHD VP8 keyframe and recover the authenticated
    /// pixel grid from its luma plane. The AEAD/replay codec still decides
    /// whether the recovered wire is admissible.
    pub fn decode_wire(&mut self, encoded: &[u8]) -> Result<[u8; WIRE], MediaError> {
        if encoded.is_empty() || encoded.len() > MAX_FRAME || !Self::is_keyframe(encoded) {
            return Err(MediaError::Frame);
        }
        let frames = self
            .decoder
            .decode(encoded)
            .map_err(|_| MediaError::Frame)?;
        let mut wire = None;
        for frame in frames {
            if wire.is_some()
                || frame.width() != FRAME_WIDTH as u32
                || frame.height() != FRAME_HEIGHT as u32
            {
                return Err(MediaError::Frame);
            }
            let DecodedImageData::Data8b(data) = frame.data() else {
                return Err(MediaError::Frame);
            };
            if data.format() != ImageFormat::I420 {
                return Err(MediaError::Frame);
            }
            let planes = data.planes();
            wire = Some(PixelGrid::read(planes.y, planes.y_stride())?);
        }
        wire.ok_or(MediaError::Frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn real_vp8_roundtrip_and_wrong_frame_refusal() {
        let mut codec = Vp8GridCodec::new().unwrap();
        let mut wire = [0x55u8; WIRE];
        // A sealed wire's length field: a full-size ciphertext.
        wire[5..7].copy_from_slice(&((WIRE - 20) as u16).to_be_bytes());
        let encoded = codec.encode_wire(&wire).unwrap();
        assert!(Vp8GridCodec::is_keyframe(&encoded));
        assert_eq!(codec.decode_wire(&encoded).unwrap(), wire);
        // A retransmission is another picture of the same wire.
        let again = codec.encode_wire(&wire).unwrap();
        assert_ne!(again, encoded);
        assert_eq!(codec.decode_wire(&again).unwrap(), wire);
        assert!(codec.decode_wire(&vec![0; MAX_FRAME + 1]).is_err());
        let filler = codec.encode_filler(1500).unwrap();
        assert!(!Vp8GridCodec::is_keyframe(&filler));
        assert!(codec.decode_wire(&filler).is_err());
    }

    /// Two roles joined by a 40 ms path, each with its own video clock,
    /// real VP8 codec and the same even RTP packetizer as
    /// `SfuMediaPeer::write_encoded` (MTU 1200). `offsets_us` is the time the
    /// discrete-event clock releases each packet, not the packetizer's plan.
    /// The receiver decodes every keyframe and skips every inter frame, as
    /// `receive_frame` does.
    mod shape {
        use super::Vp8GridCodec;
        use crate::sfu_media::{
            significant_len, CallShaper, CarrierExchange, FrameKind, MediaIssuer, Outgoing,
            ReceiveCodec, ReceivedFrame, Role, SendCodec, SlotAction,
        };
        use crate::sfu_rtp::{PacedFrame, Vp8RtpSender};
        use std::collections::VecDeque;
        use std::io::Write;
        use std::time::{Duration, Instant};

        pub struct Frame {
            pub at: Instant,
            pub kind: &'static str,
            pub bytes: usize,
            pub packets: Vec<usize>,
            pub offsets_us: Vec<u64>,
            pub rtp_ts: u32,
            pub slot_duration: Duration,
        }

        pub fn record_frame(
            paced: &PacedFrame,
            at: Instant,
            kind: &'static str,
            bytes: usize,
            slot_duration: Duration,
        ) -> Frame {
            Frame {
                at,
                kind,
                bytes,
                packets: paced
                    .packets
                    .iter()
                    .map(|packet| 12 + packet.payload.len())
                    .collect(),
                // Filled when the packet is released, not from the plan.
                offsets_us: vec![0; paced.offsets.len()],
                rtp_ts: paced.packets[0].header.timestamp,
                slot_duration,
            }
        }

        struct Release {
            at: Instant,
            frame: usize,
            packet: usize,
        }

        struct Side {
            name: &'static str,
            tx: SendCodec,
            rx: ReceiveCodec,
            ex: CarrierExchange,
            shaper: CallShaper,
            vp8: Vp8GridCodec,
            peer_vp8: Vp8GridCodec,
            rtp: Vp8RtpSender,
            frames: Vec<Frame>,
            pace: VecDeque<Release>,
            /// Added to packet i's release time. Zero for the call-shape
            /// measurement; tests use it to show the trace follows the
            /// release clock rather than the packetizer's offsets.
            send_cost: Duration,
        }

        impl Side {
            fn slot(&mut self, now: Instant) -> Vec<u8> {
                let slot = self.shaper.plan(&mut self.ex, now).unwrap();
                let (kind, wire, target) = match slot.action {
                    SlotAction::Retransmit(wire) => ("retransmit", Some(*wire), 0),
                    SlotAction::Send(out) => {
                        self.tx.set_ack(self.ex.ack_stamp());
                        let (kind, frame, bytes) = match out {
                            Outgoing::Data(bytes) => ("data", FrameKind::Data, bytes),
                            Outgoing::Fin => ("fin", FrameKind::Fin, Vec::new()),
                            Outgoing::Ack => ("ack", FrameKind::Ack, Vec::new()),
                            Outgoing::FinAck => ("finack", FrameKind::FinAck, Vec::new()),
                        };
                        let wire = self.tx.seal_next(frame, &bytes).unwrap();
                        self.ex.bind_wire(wire, now).unwrap();
                        (kind, Some(wire), 0)
                    }
                    SlotAction::KeepAlive => {
                        self.tx.set_ack(self.ex.ack_stamp());
                        let wire = self.tx.seal_next(FrameKind::KeepAlive, &[]).unwrap();
                        self.ex.stamp_sent();
                        ("keepalive", Some(wire), 0)
                    }
                    SlotAction::Filler(target) => ("filler", None, target),
                };
                let encoded = match &wire {
                    Some(wire) => self.vp8.encode_wire(wire).unwrap(),
                    None => self.vp8.encode_filler(target).unwrap(),
                };
                self.shaper
                    .record(now, encoded.len(), wire.as_ref().map(significant_len));
                let paced = self.rtp.packetize(&encoded, slot.duration).unwrap();
                let frame = self.frames.len();
                self.frames.push(record_frame(
                    &paced,
                    now,
                    kind,
                    encoded.len(),
                    slot.duration,
                ));
                for (packet, offset) in paced.offsets.iter().enumerate() {
                    self.pace.push_back(Release {
                        at: now + *offset + self.send_cost.saturating_mul(packet as u32),
                        frame,
                        packet,
                    });
                }
                encoded
            }

            fn release_due(&mut self, now: Instant) {
                while self.pace.front().is_some_and(|release| release.at <= now) {
                    let release = self.pace.pop_front().expect("due packet");
                    let frame = &mut self.frames[release.frame];
                    frame.offsets_us[release.packet] =
                        release.at.duration_since(frame.at).as_micros() as u64;
                }
            }

            fn accept(&mut self, encoded: &[u8]) {
                if !Vp8GridCodec::is_keyframe(encoded) {
                    return;
                }
                let wire = self
                    .peer_vp8
                    .decode_wire(encoded)
                    .expect("every keyframe decodes");
                match self.rx.open(&wire).unwrap() {
                    ReceivedFrame::Fresh(frame) => self.ex.observe(frame).unwrap(),
                    ReceivedFrame::Duplicate { kind, .. } => {
                        if matches!(kind, FrameKind::Data | FrameKind::Fin) {
                            self.ex.note_duplicate(kind)
                        }
                    }
                    ReceivedFrame::Stale => {}
                }
            }
        }

        fn sides(start: Instant, send_cost: Duration) -> [Side; 2] {
            let issuer = MediaIssuer::new(1).unwrap();
            issuer
                .reserve(
                    [8; 16],
                    [9; 16],
                    "room_1".into(),
                    "client_1".into(),
                    "server_1".into(),
                    Instant::now() + Duration::from_secs(25),
                )
                .unwrap();
            let client = issuer.take(Role::Client, [8; 16], None).unwrap();
            let server = issuer
                .take(Role::Intermediary, [8; 16], Some([9; 16]))
                .unwrap();
            let mut out = Vec::new();
            for (name, descriptor) in [("c2s", client), ("s2c", server)] {
                let (tx, rx) = descriptor.split().unwrap();
                out.push(Side {
                    name,
                    tx,
                    rx,
                    ex: CarrierExchange::new(),
                    shaper: CallShaper::new(start),
                    vp8: Vp8GridCodec::new().unwrap(),
                    peer_vp8: Vp8GridCodec::new().unwrap(),
                    rtp: Vp8RtpSender::new(rand::random(), 96),
                    frames: Vec::new(),
                    pace: VecDeque::new(),
                    send_cost,
                });
            }
            let server = out.pop().unwrap();
            let client = out.pop().unwrap();
            [client, server]
        }

        /// Echo `payload` bytes (client writes, server echoes, both FIN)
        /// after `idle` of silence. Returns both logs and the echo time.
        pub fn run(payload: usize, idle: Duration) -> ([Vec<Frame>; 2], Duration) {
            run_cost(payload, idle, Duration::ZERO)
        }

        pub fn run_cost(
            payload: usize,
            idle: Duration,
            send_cost: Duration,
        ) -> ([Vec<Frame>; 2], Duration) {
            let start = Instant::now();
            let mut sides = sides(start, send_cost);
            let data: Vec<u8> = (0..payload).map(|n| (n * 17 + 9) as u8).collect();
            let (mut written, mut echoed) = (0usize, Vec::new());
            let mut echo = VecDeque::new();
            let mut server_fin = false;
            let mut path: Vec<(Instant, usize, Vec<u8>)> = Vec::new();
            let mut now = start;
            let took = loop {
                assert!(
                    now < start + idle + Duration::from_secs(90),
                    "did not finish"
                );
                let next = [sides[0].shaper.next_slot(), sides[1].shaper.next_slot()]
                    .into_iter()
                    .chain(path.iter().map(|(at, _, _)| *at))
                    .chain(
                        sides
                            .iter()
                            .filter_map(|side| side.pace.front().map(|release| release.at)),
                    )
                    .min()
                    .unwrap();
                now = next.max(now);
                path.sort_by_key(|(at, _, _)| *at);
                while path.first().is_some_and(|(at, _, _)| *at <= now) {
                    let (_, to, encoded) = path.remove(0);
                    sides[to].accept(&encoded);
                }
                for side in &mut sides {
                    side.release_due(now);
                }
                echoed.extend(sides[0].ex.take_deliver());
                echo.extend(sides[1].ex.take_deliver());
                server_fin |= sides[1].ex.poll_inbound_fin();
                let _ = sides[0].ex.poll_inbound_fin();
                if now >= start + idle {
                    while written < payload && sides[0].ex.outbound_space() > 0 {
                        let n = sides[0].ex.outbound_space().min(payload - written);
                        sides[0].ex.push_outbound(&data[written..written + n]);
                        written += n;
                    }
                    if payload > 0 && echoed.len() == payload {
                        sides[0].ex.close_outbound();
                    }
                }
                while !echo.is_empty() && sides[1].ex.outbound_space() > 0 {
                    let n = sides[1].ex.outbound_space().min(echo.len());
                    let chunk: Vec<u8> = echo.drain(..n).collect();
                    sides[1].ex.push_outbound(&chunk);
                }
                if server_fin && echo.is_empty() {
                    sides[1].ex.close_outbound();
                }
                for (index, side) in sides.iter_mut().enumerate() {
                    if side.shaper.next_slot() <= now {
                        let encoded = side.slot(now);
                        path.push((now + Duration::from_millis(40), 1 - index, encoded));
                    }
                }
                let idle_done = payload == 0 && now >= start + idle;
                let transfer_done =
                    payload > 0 && sides[0].ex.is_complete() && sides[1].ex.is_complete();
                if idle_done || transfer_done {
                    for side in &mut sides {
                        while let Some(release) = side.pace.pop_front() {
                            let frame = &mut side.frames[release.frame];
                            frame.offsets_us[release.packet] =
                                release.at.duration_since(frame.at).as_micros() as u64;
                        }
                    }
                    if transfer_done {
                        assert_eq!(echoed, data);
                        break now - start - idle;
                    }
                    break now - start;
                }
            };
            let [client, server] = sides;
            assert_eq!((client.name, server.name), ("c2s", "s2c"));
            ([client.frames, server.frames], took)
        }

        pub fn write_csv(out: &mut impl Write, scenario: &str, logs: &[Vec<Frame>; 2]) {
            for (dir, frames) in ["c2s", "s2c"].iter().zip(logs) {
                let start = frames[0].at;
                for frame in frames {
                    let sizes: Vec<String> =
                        frame.packets.iter().map(ToString::to_string).collect();
                    let offsets: Vec<String> =
                        frame.offsets_us.iter().map(ToString::to_string).collect();
                    writeln!(
                        out,
                        "{scenario},{dir},{:.3},{},{},{},{},{},{}",
                        frame.at.duration_since(start).as_secs_f64() * 1e3,
                        frame.kind,
                        frame.bytes,
                        frame.packets.len(),
                        sizes.join(";"),
                        frame.rtp_ts,
                        offsets.join(";")
                    )
                    .unwrap();
                }
            }
        }

        pub fn window_peak(frames: &[Frame]) -> usize {
            frames
                .iter()
                .map(|end| {
                    frames
                        .iter()
                        .filter(|f| {
                            f.at <= end.at && end.at.duration_since(f.at) < Duration::from_secs(1)
                        })
                        .map(|f| f.bytes)
                        .sum::<usize>()
                })
                .max()
                .unwrap()
        }
    }

    /// Before: each data frame was a full forced keyframe of 20-23 KB (36 KB
    /// first), about 2.6 Mbit/s each way. With the real encoder every
    /// sliding second now stays under the cap, data frames vary in size,
    /// every keyframe decodes, and the echo completes.
    #[test]
    fn real_encoder_bulk_echo_holds_the_cap_and_decodes_every_frame() {
        let ([client, server], took) = shape::run(96_000, Duration::ZERO);
        for frames in [&client, &server] {
            let peak = shape::window_peak(frames);
            assert!(
                peak * 8 <= crate::sfu_media::CAP_BITS_PER_SECOND,
                "one second carried {} bit",
                peak * 8
            );
            let data: Vec<usize> = frames
                .iter()
                .filter(|f| f.kind == "data")
                .map(|f| f.bytes)
                .collect();
            assert!(data.len() > 20);
            assert!(data.iter().all(|&bytes| bytes <= 14_500), "{data:?}");
            let distinct: std::collections::HashSet<_> = data.iter().collect();
            assert!(distinct.len() * 10 >= data.len() * 9, "frame sizes repeat");
            // About nine RTP packets per full frame, not the old 18.
            let packets = frames.iter().map(|f| f.packets.len()).max().unwrap();
            assert!(packets <= 13, "{packets} packets in one frame");
        }
        assert!(took < Duration::from_secs(6), "echo took {took:?}");
    }

    /// Before: a keepalive every 2 s exactly and nothing in between.
    #[test]
    fn real_encoder_idle_stream_is_fifteen_cheap_inter_frames_a_second() {
        let ([client, server], took) = shape::run(0, Duration::from_secs(3));
        for frames in [&client, &server] {
            let per_second = frames.len() as f64 / took.as_secs_f64();
            assert!((14.0..=16.0).contains(&per_second), "{per_second} fps");
            assert_eq!(frames[0].kind, "keepalive");
            let fillers: Vec<usize> = frames
                .iter()
                .filter(|f| f.kind == "filler")
                .map(|f| f.bytes)
                .collect();
            assert!(fillers.len() >= 38);
            let mean = fillers.iter().sum::<usize>() as f64 / fillers.len() as f64;
            assert!(
                (700.0..=2_600.0).contains(&mean),
                "idle frames average {mean} B"
            );
            assert!(fillers.iter().all(|&bytes| bytes < 6_000));
            // The RTP clock follows the jittered capture clock, not +6000.
            let steps: std::collections::HashSet<u32> = frames
                .windows(2)
                .map(|w| w[1].rtp_ts.wrapping_sub(w[0].rtp_ts))
                .collect();
            assert!(steps.len() > 5);
            assert!(steps.iter().all(|step| (5_200..=6_800).contains(step)));
        }
    }

    #[test]
    fn submicrosecond_slot_precision_reaches_pace_expectation() {
        // The 15 fps capture clock retains nanoseconds. Rounding it to whole
        // microseconds before recomputing packet offsets can move a packet by
        // one microsecond at a division boundary.
        let duration = Duration::from_nanos(66_667_666);
        let mut sender = crate::sfu_rtp::Vp8RtpSender::new(1, 96);
        let encoded = vec![0x55; 2_500];
        let paced = sender.packetize(&encoded, duration).unwrap();
        assert_eq!(paced.packets.len(), 3);
        let frame = shape::record_frame(
            &paced,
            std::time::Instant::now(),
            "filler",
            encoded.len(),
            duration,
        );
        let actual = paced.offsets[1].as_micros();
        assert_eq!(actual, 8_889);
        assert_eq!(frame.slot_duration, duration);
        let expected =
            crate::sfu_rtp::pace_offsets(frame.packets.len(), frame.slot_duration)[1].as_micros();
        assert_eq!(
            expected, actual,
            "trace must retain the capture slot precision"
        );
    }

    #[test]
    fn pace_gap_follows_the_release_clock() {
        let cost = Duration::from_micros(500);
        let (logs, _) = shape::run_cost(0, Duration::from_secs(1), cost);
        let mut checked = 0usize;
        for frames in &logs {
            for frame in frames {
                if frame.offsets_us.len() < 2 {
                    continue;
                }
                let plan = crate::sfu_rtp::pace_offsets(frame.packets.len(), frame.slot_duration);
                assert_eq!(frame.offsets_us[0], 0);
                assert_eq!(
                    frame.offsets_us[1],
                    plan[1].as_micros() as u64 + cost.as_micros() as u64,
                    "packet 1 was stamped from the packetizer offset"
                );
                checked += 1;
            }
        }
        assert!(checked > 0, "no multi-packet frame");
    }

    /// Writes the per-frame trace that `scripts/qa/sfu-shape-summary.py`
    /// summarises: `AEGIS_SFU_SHAPE_OUT=trace.csv cargo test -p aegis-webrtc
    /// --features sfu-media-vp8 --lib measure_call_shape -- --ignored`.
    #[test]
    #[ignore = "measurement; writes AEGIS_SFU_SHAPE_OUT"]
    fn measure_call_shape() {
        let path = std::env::var("AEGIS_SFU_SHAPE_OUT").expect("AEGIS_SFU_SHAPE_OUT");
        let mut out = std::fs::File::create(path).unwrap();
        use std::io::Write;
        writeln!(
            out,
            "scenario,dir,t_ms,kind,frame_bytes,rtp_packets,rtp_sizes,rtp_ts,rtp_off_us"
        )
        .unwrap();
        let (logs, took) = shape::run(262_144, Duration::ZERO);
        println!(
            "transfer: {:.0} B/s each way in {took:?}",
            262_144.0 / took.as_secs_f64()
        );
        shape::write_csv(&mut out, "transfer", &logs);
        let (logs, _) = shape::run(0, Duration::from_secs(20));
        shape::write_csv(&mut out, "idle", &logs);
    }

    #[test]
    fn filler_needs_a_keyframe_first_and_stays_an_inter_frame() {
        let mut codec = Vp8GridCodec::new().unwrap();
        assert_eq!(codec.encode_filler(1500), Err(MediaError::Frame));
        let mut wire = [0u8; WIRE];
        wire[5..7].copy_from_slice(&16u16.to_be_bytes());
        codec.encode_wire(&wire).unwrap();
        // Automatic keyframes are disabled; well past libvpx's default
        // keyframe distance every filler is still an inter frame.
        for target in (0..150).map(|n| 600 + n * 16) {
            let filler = codec.encode_filler(target).unwrap();
            assert!(!Vp8GridCodec::is_keyframe(&filler));
            assert!(filler.len() < 6_000, "filler of {} bytes", filler.len());
        }
    }
}
