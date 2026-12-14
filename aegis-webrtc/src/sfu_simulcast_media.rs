//! Diagnostic-only real encoders/packetizer. No socket, grant or profile promotion.
use super::{CandidateLayout, L1T3Dependencies, SharedClock};
use crate::{Error, PacedFrame, Result, RtpStreamIdentity, Vp8RtpSender};
use bytes::Bytes;
use rtc::rtp::{Header, Packet as RtpPacket};
use std::{
    collections::VecDeque,
    num::NonZero,
    time::{Duration, Instant},
};
use vpx_rs::{
    enc::{CodecId, KeyFrameMode},
    Encoder, EncoderConfig, EncoderFrameFlags, EncodingDeadline, ImageFormat, Packet, RateControl,
    Timebase, YUVImageData,
};

pub struct CandidateEncoders {
    layout: CandidateLayout,
    encoders: Vec<Encoder<u8>>,
    pts: [i64; 3],
    started: [bool; 3],
    positions: [usize; 3],
    failed: bool,
}

impl CandidateEncoders {
    pub fn new(layout: &CandidateLayout) -> Result<Self> {
        Self::new_with_rates(layout, [layout.fps; 3])
    }

    /// Частоты — allocation caller-а, не target из fake-камеры t33.
    pub fn new_with_rates(layout: &CandidateLayout, fps: [u16; 3]) -> Result<Self> {
        layout.validate()?;
        if fps.iter().any(|value| !(1..=60).contains(value)) {
            return Err(Error::Configuration);
        }
        let mut encoders = Vec::with_capacity(3);
        for (layer, rate) in layout.layers.iter().zip(fps) {
            let mut cfg = EncoderConfig::<u8>::new(
                CodecId::VP8,
                u32::from(layer.width),
                u32::from(layer.height),
                Timebase {
                    num: NonZero::new(1).ok_or(Error::Configuration)?,
                    den: NonZero::new(rate.into()).ok_or(Error::Configuration)?,
                },
                RateControl::ConstantBitRate(layer.bitrate_kbps),
            )
            .map_err(|_| Error::Configuration)?;
            cfg.threads = 1;
            cfg.lag_in_frames = 0;
            cfg.kf_mode = KeyFrameMode::Disabled;
            cfg.rc_dropframe_thresh = 0;
            cfg.error_resilient = vpx_rs::enc::ErrorResilient::DEFAULT;
            let mut encoder = Encoder::new(cfg).map_err(|_| Error::Configuration)?;
            encoder
                .codec_control_set(vpx_rs::enc::ctrl::EncoderControlSet::EnableAutoAltRef(0))
                .map_err(|_| Error::Configuration)?;
            encoder
                .codec_control_set(vpx_rs::enc::ctrl::EncoderControlSet::CpuUsed(4))
                .map_err(|_| Error::Configuration)?;
            encoders.push(encoder);
        }
        Ok(Self {
            layout: layout.clone(),
            encoders,
            pts: [0; 3],
            started: [false; 3],
            positions: [0; 3],
            failed: false,
        })
    }

    /// Plain I420 picture, not an AEAD wire. Only the existing high-resolution
    /// PixelGrid codec may claim decoded AEAD; scaling is never such a claim.
    pub fn encode_i420(&mut self, input: &[u8], keyframe: bool) -> Result<[Vec<u8>; 3]> {
        let frames = self.encode_layers(input, [true; 3], [keyframe; 3])?;
        let [q, h, f] = frames;
        Ok([
            q.ok_or(Error::Channel)?,
            h.ok_or(Error::Channel)?,
            f.ok_or(Error::Channel)?,
        ])
    }

    /// Невыпущенный слой не меняет codec/history/PTS. PLI может требовать KF
    /// только у одного слоя, без сброса общего frame/TCC counter.
    pub fn encode_layers(
        &mut self,
        input: &[u8],
        active: [bool; 3],
        keyframes: [bool; 3],
    ) -> Result<[Option<Vec<u8>>; 3]> {
        let high = &self.layout.layers[2];
        let (width, height) = (usize::from(high.width), usize::from(high.height));
        if self.failed
            || !active.iter().any(|v| *v)
            || input.len() != width * height * 3 / 2
            || (0..3).any(|i| {
                (active[i] && !self.started[i] && !keyframes[i]) || (!active[i] && keyframes[i])
            })
        {
            return Err(Error::Channel);
        }
        let mut result: [Option<Vec<u8>>; 3] = std::array::from_fn(|_| None);
        // Native codec state cannot be cloned transactionally. A partial error
        // poisons the complete group; never continue with diverged prediction.
        self.failed = true;
        for (index, layer) in self.layout.layers.iter().enumerate() {
            if !active[index] {
                continue;
            }
            let keyframe = keyframes[index];
            let (w, h) = (usize::from(layer.width), usize::from(layer.height));
            let scaled = scale_i420(input, width, height, w, h);
            let image = YUVImageData::from_raw_data(ImageFormat::I420, w, h, &scaled)
                .map_err(|_| Error::Channel)?;
            let flags = temporal_flags(self.positions[index], keyframe);
            let packets = self.encoders[index]
                .encode(self.pts[index], 1, image, EncodingDeadline::Realtime, flags)
                .map_err(|_| Error::Channel)?;
            for packet in packets {
                if let Packet::CompressedFrame(frame) = packet {
                    if result[index].is_some()
                        || frame.data.is_empty()
                        || frame.data.len() > 1024 * 1024
                        || frame.flags.is_key != keyframe
                        || crate::sfu_vp8::Vp8GridCodec::is_keyframe(&frame.data) != keyframe
                    {
                        return Err(Error::Channel);
                    }
                    result[index] = Some(frame.data);
                }
            }
            if result[index].is_none() {
                return Err(Error::Channel);
            }
            self.pts[index] = self.pts[index].checked_add(1).ok_or(Error::Channel)?;
            self.started[index] = true;
            self.positions[index] = if keyframe {
                0
            } else {
                (self.positions[index] + 1) % 8
            };
        }
        self.failed = false;
        Ok(result)
    }
}

fn temporal_flags(position: usize, keyframe: bool) -> EncoderFrameFlags {
    use vpx_rs::EncoderFrameFlags as F;
    if keyframe {
        return F::FORCE_KF;
    }
    let mut flags = F::NO_REF_ARF | F::NO_UDP_ARF;
    match position % 8 {
        0 => {
            flags |= F::NO_REF_GF | F::NO_UDP_LAST | F::NO_UDP_GF | F::NO_UDP_ENTROPY;
        }
        1 => {
            flags |= F::NO_REF_GF | F::NO_UDP_LAST | F::FORCE_GF | F::NO_UDP_ENTROPY;
        }
        2 | 6 => {
            flags |= F::NO_REF_LAST | F::NO_UDP_LAST | F::NO_UDP_GF | F::NO_UDP_ENTROPY;
        }
        3 | 7 => {
            flags |= F::NO_REF_GF | F::NO_UDP_GF;
        }
        4 => {
            flags |= F::NO_UDP_LAST | F::NO_UDP_GF | F::NO_UDP_ENTROPY;
        }
        5 => {
            flags |= F::NO_UDP_LAST | F::FORCE_GF | F::NO_UDP_ENTROPY;
        }
        _ => unreachable!(),
    }
    flags
}

fn scale_i420(input: &[u8], sw: usize, sh: usize, dw: usize, dh: usize) -> Vec<u8> {
    let mut out = vec![0; dw * dh * 3 / 2];
    let mut source = 0;
    let mut target = 0;
    for (swidth, sheight, width, height) in [
        (sw, sh, dw, dh),
        (sw / 2, sh / 2, dw / 2, dh / 2),
        (sw / 2, sh / 2, dw / 2, dh / 2),
    ] {
        for y in 0..height {
            for x in 0..width {
                out[target + y * width + x] =
                    input[source + (y * sheight / height) * swidth + x * swidth / width];
            }
        }
        source += swidth * sheight;
        target += width * height;
    }
    out
}

pub struct CandidateBatch {
    pub packets: Vec<RtpPacket>,
    pub offsets: Vec<Duration>,
}

#[derive(Clone)]
pub struct CandidatePacketizer {
    layout: CandidateLayout,
    primary: [u32; 3],
    rtx: [Option<u32>; 3],
    senders: [Vp8RtpSender; 3],
    clock: SharedClock,
    reserve: usize,
    dependencies: [L1T3Dependencies; 3],
    reported: [bool; 3],
}

impl CandidatePacketizer {
    pub fn new(
        layout: &CandidateLayout,
        primary: [u32; 3],
        rtx: [Option<u32>; 3],
        clock: SharedClock,
    ) -> Result<Self> {
        layout.validate_ssrcs(primary, rtx)?;
        if clock.fps != layout.fps {
            return Err(Error::Configuration);
        }
        let identity = |index: usize| {
            RtpStreamIdentity::new(
                &layout.mid,
                &layout.layers[index].rid,
                layout.extension_order,
            )
        };
        let senders = [
            Vp8RtpSender::with_stream_identity(primary[0], layout.payload_type, identity(0)?)?,
            Vp8RtpSender::with_stream_identity(primary[1], layout.payload_type, identity(1)?)?,
            Vp8RtpSender::with_stream_identity(primary[2], layout.payload_type, identity(2)?)?,
        ];
        let mut reserve = 0;
        if layout.rtx_payload_type.is_some() {
            for layer in &layout.layers {
                for dd in [3usize, 5, 6, 23] {
                    let primary_header = if dd > 16 { 2 } else { 1 };
                    let p = 4
                        + (4 * primary_header + 2 + layer.rid.len() + layout.mid.len() + dd)
                            .div_ceil(4)
                            * 4;
                    let h = if layout.rtx_extension_order.contains(&13) && dd > 16 {
                        2
                    } else {
                        1
                    };
                    let n: usize = layout
                        .rtx_extension_order
                        .iter()
                        .map(|id| {
                            h + match id {
                                4 => 2,
                                9 => layout.mid.len(),
                                11 => layer.rid.len(),
                                13 => dd,
                                _ => 0,
                            }
                        })
                        .sum();
                    reserve = reserve.max((4 + n.div_ceil(4) * 4).saturating_sub(p) + 2);
                }
            }
        }
        Ok(Self {
            layout: layout.clone(),
            primary,
            rtx,
            senders,
            clock,
            reserve: reserve + 8, // Dynamic global fdiffs can occupy 8 DD bytes.
            dependencies: std::array::from_fn(|_| L1T3Dependencies::default()),
            reported: [false; 3],
        })
    }

    pub fn packetize(&mut self, encoded: [&[u8]; 3], interval: Duration) -> Result<CandidateBatch> {
        let result = self.packetize_layers(encoded.map(Some), self.clock.timestamp, interval)?;
        self.clock.advance_timestamp();
        Ok(result)
    }

    /// Equal-rate/atomic-batch diagnostic convenience. Для RR/RTX между
    /// пакетами использовать plan_layers + emit_primary в порядке отправки.
    pub fn packetize_layers(
        &mut self,
        encoded: [Option<&[u8]>; 3],
        timestamp: u32,
        interval: Duration,
    ) -> Result<CandidateBatch> {
        let mut next = self.clone();
        let mut batch = next.plan_layers(encoded, timestamp, interval)?;
        for packet in &mut batch.packets {
            *packet = next.emit_primary(packet.clone())?;
        }
        *self = next;
        Ok(batch)
    }

    /// Назначает только frame/DD/sequence. TCC=placeholder; результат ещё
    /// НЕ готов к сети/remember(). Сохранять порядок primaries, допуская
    /// authenticated RR и RTX/padding между emit_primary вызовами.
    pub fn plan_layers(
        &mut self,
        encoded: [Option<&[u8]>; 3],
        timestamp: u32,
        interval: Duration,
    ) -> Result<CandidateBatch> {
        if encoded.iter().all(Option::is_none)
            || encoded
                .iter()
                .flatten()
                .any(|frame| frame.is_empty() || frame.len() > 1024 * 1024)
        {
            return Err(Error::Channel);
        }
        let mut senders = self.senders.clone();
        let mut clock = self.clock.clone();
        let mut dependencies = self.dependencies.clone();
        let mut pending = Vec::new();
        for (index, (sender, frame)) in senders.iter_mut().zip(encoded).enumerate() {
            let Some(frame) = frame else {
                continue;
            };
            let stamp = clock.next_frame(timestamp)?;
            let keyframe = crate::sfu_vp8::Vp8GridCodec::is_keyframe(frame);
            let dependency = dependencies[index].next(stamp.serial(), keyframe)?;
            sender.candidate_clock(stamp.frame_number, stamp.timestamp, self.reserve)?;
            if keyframe {
                sender.request_structure();
            }
            let PacedFrame {
                mut packets,
                offsets,
                ..
            } = sender.packetize(frame, interval)?;
            let count = packets.len();
            for (part, packet) in packets.iter_mut().enumerate() {
                let start = part == 0;
                let end = part + 1 == count;
                let dd = if keyframe && start {
                    let mut raw = self.layout.layers[index].dependency_structure;
                    raw[..3].copy_from_slice(&crate::chrome_rtp::dd_header(
                        start,
                        end,
                        0,
                        stamp.frame_number,
                    ));
                    raw.to_vec()
                } else if keyframe || !dependency.custom {
                    crate::chrome_rtp::dd_header(
                        start,
                        end,
                        dependency.template,
                        stamp.frame_number,
                    )
                    .to_vec()
                } else {
                    crate::chrome_rtp::custom_descriptor(
                        start,
                        end,
                        dependency.template,
                        &dependency.fdiffs,
                        stamp.frame_number,
                    )
                    .map_err(|_| Error::Channel)?
                };
                let mut header = Header {
                    extension: true,
                    extension_profile: if dd.len() > 16 { 0x1000 } else { 0xbede },
                    extensions: Vec::new(),
                    extensions_padding: 0,
                    ..packet.header.clone()
                };
                let ids: &[u8] = if self.reported[index] {
                    &[4, 13]
                } else {
                    &self.layout.extension_order
                };
                for id in ids {
                    let value = match id {
                        4 => Bytes::copy_from_slice(&[0, 0]), // Assigned only by emit_primary.
                        9 => Bytes::copy_from_slice(self.layout.mid.as_bytes()),
                        10 => Bytes::copy_from_slice(self.layout.layers[index].rid.as_bytes()),
                        13 => Bytes::copy_from_slice(&dd),
                        _ => return Err(Error::Configuration),
                    };
                    header
                        .set_extension(*id, value)
                        .map_err(|_| Error::Channel)?;
                }
                packet.header = header;
                packet_bytes(packet)?;
            }
            pending.extend(
                packets
                    .into_iter()
                    .zip(offsets)
                    .enumerate()
                    .map(|(packet_index, (packet, offset))| (offset, index, packet_index, packet)),
            );
        }
        pending.sort_by_key(|(offset, layer, packet, _)| (*offset, *layer, *packet));
        let mut result = CandidateBatch {
            packets: Vec::with_capacity(pending.len()),
            offsets: Vec::with_capacity(pending.len()),
        };
        for (offset, _, _, packet) in pending {
            result.packets.push(packet);
            result.offsets.push(offset);
        }
        self.senders = senders;
        self.clock = clock;
        self.dependencies = dependencies;
        Ok(result)
    }

    /// Непосредственно перед отправкой: текущая RR-фаза и единый TCC counter.
    /// Этот метод не выполняет I/O и не заменяет admission или transport witness.
    pub fn emit_primary(&mut self, mut packet: RtpPacket) -> Result<RtpPacket> {
        let index = self
            .primary
            .iter()
            .position(|value| *value == packet.header.ssrc)
            .ok_or(Error::Channel)?;
        let dd = packet.header.get_extension(13).ok_or(Error::Channel)?;
        if packet.header.version != 2
            || !packet.header.extension
            || packet.payload.is_empty()
            || packet.header.payload_type != self.layout.payload_type
            || packet.header.padding
            || !packet.header.csrc.is_empty()
            || !matches!(dd.len(), 3 | 5 | 6 | 7 | 8 | 23)
        {
            return Err(Error::Channel);
        }
        let mut clock = self.clock.clone();
        let mut header = Header {
            extension: true,
            extension_profile: if dd.len() == 23 { 0x1000 } else { 0xbede },
            extensions: Vec::new(),
            extensions_padding: 0,
            ..packet.header.clone()
        };
        let ids: &[u8] = if self.reported[index] {
            &[4, 13]
        } else {
            &self.layout.extension_order
        };
        for id in ids {
            let value = match id {
                4 => Bytes::copy_from_slice(&clock.next_transport().to_be_bytes()),
                9 => Bytes::copy_from_slice(self.layout.mid.as_bytes()),
                10 => Bytes::copy_from_slice(self.layout.layers[index].rid.as_bytes()),
                13 => dd.clone(),
                _ => return Err(Error::Configuration),
            };
            header
                .set_extension(*id, value)
                .map_err(|_| Error::Channel)?;
        }
        packet.header = header;
        packet_bytes(&packet)?;
        self.clock = clock;
        Ok(packet)
    }

    /// Только уже аутентифицированный inbound SRTCP. Sender SSRC сам по себе
    /// не ACK: нужен именно report block о primary SSRC, не о RTX/foreign.
    pub fn observe_receiver_reports(&mut self, packets: &[Box<dyn rtc::rtcp::Packet>]) -> usize {
        let mut changed = 0;
        for packet in packets {
            if let Some(rr) = packet
                .as_any()
                .downcast_ref::<rtc::rtcp::receiver_report::ReceiverReport>()
            {
                for block in &rr.reports {
                    if let Some(index) = self.primary.iter().position(|ssrc| *ssrc == block.ssrc) {
                        if !self.reported[index] {
                            self.reported[index] = true;
                            changed += 1;
                        }
                    }
                }
            }
        }
        changed
    }

    pub fn retransmit(
        &mut self,
        cache: &mut CandidateRtxCache,
        ssrc: u32,
        sequence: u16,
        now: Instant,
    ) -> Result<Option<RtpPacket>> {
        if self.layout != cache.layout || self.primary != cache.primary || self.rtx != cache.rtx {
            return Err(Error::Configuration);
        }
        cache.retransmit(ssrc, sequence, &mut self.clock, now)
    }

    pub fn padding(
        &mut self,
        cache: &mut CandidateRtxCache,
        layer: usize,
        timestamp: u32,
    ) -> Result<RtpPacket> {
        if self.layout != cache.layout || self.primary != cache.primary || self.rtx != cache.rtx {
            return Err(Error::Configuration);
        }
        cache.padding(layer, timestamp, &mut self.clock)
    }
}

/// Session-local bounded primary history. RTX uses OSN, its own sequence/SSRC,
/// explicit repaired RID/order/profile, and the same TCC allocator as primaries.
pub struct CandidateRtxCache {
    layout: CandidateLayout,
    primary: [u32; 3],
    rtx: [Option<u32>; 3],
    sequence: [u16; 3],
    packets: VecDeque<(Instant, RtpPacket, usize)>,
    bytes: usize,
    max_packets: usize,
    max_bytes: usize,
    max_age: Duration,
}

impl CandidateRtxCache {
    pub fn new(
        layout: &CandidateLayout,
        primary: [u32; 3],
        rtx: [Option<u32>; 3],
        sequence: [u16; 3],
        max_packets: usize,
        max_bytes: usize,
        max_age: Duration,
    ) -> Result<Self> {
        layout.validate_ssrcs(primary, rtx)?;
        if max_packets == 0
            || max_packets > 4096
            || max_bytes == 0
            || max_bytes > 4 * 1024 * 1024
            || max_age.is_zero()
            || max_age > Duration::from_secs(30)
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            layout: layout.clone(),
            primary,
            rtx,
            sequence,
            packets: VecDeque::new(),
            bytes: 0,
            max_packets,
            max_bytes,
            max_age,
        })
    }
    pub fn remember(&mut self, packet: RtpPacket, now: Instant) -> Result<()> {
        let Some(index) = self.primary.iter().position(|v| *v == packet.header.ssrc) else {
            return Err(Error::Channel);
        };
        let ids = packet.header.get_extension_ids();
        let initial = ids == self.layout.extension_order;
        let steady = ids == [4, 13];
        let dd = packet.header.get_extension(13).ok_or(Error::Channel)?;
        if packet.header.version != 2
            || !packet.header.extension
            || packet.payload.is_empty()
            || packet.header.payload_type != self.layout.payload_type
            || !packet.header.csrc.is_empty()
            || packet.header.padding
            || (!initial && !steady)
            || !matches!(dd.len(), 3 | 5 | 6 | 7 | 8 | 23)
            || packet.header.get_extension(4).is_none_or(|v| v.len() != 2)
            || packet.header.extension_profile != (if dd.len() == 23 { 0x1000 } else { 0xbede })
            || (initial
                && (packet
                    .header
                    .get_extension(9)
                    .is_none_or(|v| v.as_ref() != self.layout.mid.as_bytes())
                    || packet
                        .header
                        .get_extension(10)
                        .is_none_or(|v| v.as_ref() != self.layout.layers[index].rid.as_bytes())))
        {
            return Err(Error::Channel);
        }
        let size = packet_bytes(&packet)?;
        if size > self.max_bytes {
            return Err(Error::Channel);
        }
        while !self.packets.is_empty()
            && (self.packets.len() >= self.max_packets
                || self.bytes + size > self.max_bytes
                || now.saturating_duration_since(self.packets[0].0) > self.max_age)
        {
            self.bytes -= self.packets.pop_front().ok_or(Error::Channel)?.2;
        }
        self.bytes += size;
        self.packets.push_back((now, packet, size));
        Ok(())
    }
    fn retransmit(
        &mut self,
        ssrc: u32,
        original: u16,
        clock: &mut SharedClock,
        now: Instant,
    ) -> Result<Option<RtpPacket>> {
        let Some(index) = self.primary.iter().position(|value| *value == ssrc) else {
            return Err(Error::Channel);
        };
        let Some((at, packet, _)) = self.packets.iter().rev().find(|(_, packet, _)| {
            packet.header.ssrc == ssrc && packet.header.sequence_number == original
        }) else {
            return Ok(None);
        };
        if now.saturating_duration_since(*at) > self.max_age {
            return Ok(None);
        }
        let mut next_clock = clock.clone();
        let dd = packet.header.get_extension(13).ok_or(Error::Channel)?;
        let mut header = Header {
            version: 2,
            marker: packet.header.marker,
            timestamp: packet.header.timestamp,
            ssrc: self.rtx[index].ok_or(Error::Configuration)?,
            payload_type: self.layout.rtx_payload_type.ok_or(Error::Configuration)?,
            sequence_number: self.sequence[index],
            extension: true,
            extension_profile: if self.layout.rtx_extension_order.contains(&13) && dd.len() > 16 {
                0x1000
            } else {
                0xbede
            },
            ..Header::default()
        };
        for id in &self.layout.rtx_extension_order {
            let value = match id {
                4 => Bytes::copy_from_slice(&next_clock.next_transport().to_be_bytes()),
                9 => Bytes::copy_from_slice(self.layout.mid.as_bytes()),
                11 => Bytes::copy_from_slice(self.layout.layers[index].rid.as_bytes()),
                13 => packet.header.get_extension(13).ok_or(Error::Channel)?,
                _ => return Err(Error::Configuration),
            };
            header
                .set_extension(*id, value)
                .map_err(|_| Error::Channel)?;
        }
        let mut payload = Vec::with_capacity(packet.payload.len() + 2);
        payload.extend_from_slice(&original.to_be_bytes());
        payload.extend_from_slice(&packet.payload);
        let result = RtpPacket {
            header,
            payload: Bytes::from(payload),
        };
        packet_bytes(&result)?;
        self.sequence[index] = self.sequence[index].wrapping_add(1);
        *clock = next_clock;
        Ok(Some(result))
    }

    fn padding(
        &mut self,
        index: usize,
        timestamp: u32,
        clock: &mut SharedClock,
    ) -> Result<RtpPacket> {
        if index >= 3 {
            return Err(Error::Configuration);
        }
        let mut next = clock.clone();
        let mut header = Header {
            version: 2,
            padding: true,
            extension: true,
            extension_profile: 0xbede,
            payload_type: self.layout.rtx_payload_type.ok_or(Error::Configuration)?,
            ssrc: self.rtx[index].ok_or(Error::Configuration)?,
            sequence_number: self.sequence[index],
            timestamp,
            ..Header::default()
        };
        for (id, value) in [
            (9, Bytes::copy_from_slice(self.layout.mid.as_bytes())),
            (
                11,
                Bytes::copy_from_slice(self.layout.layers[index].rid.as_bytes()),
            ),
            (
                4,
                Bytes::copy_from_slice(&next.next_transport().to_be_bytes()),
            ),
        ] {
            header
                .set_extension(id, value)
                .map_err(|_| Error::Channel)?;
        }
        // Empty payload => rtc marshaller writes actual RFC3550 padding octets.
        // No fake OSN/media/DD, no captured probe-volume or timing target.
        let packet = RtpPacket {
            header,
            payload: Bytes::new(),
        };
        packet_bytes(&packet)?;
        self.sequence[index] = self.sequence[index].wrapping_add(1);
        *clock = next;
        Ok(packet)
    }
}

fn packet_bytes(packet: &RtpPacket) -> Result<usize> {
    let ids = packet.header.get_extension_ids();
    if ids.len() > 4
        || !packet.header.csrc.is_empty()
        || packet.header.extensions_padding > 3
        || packet.payload.len() > 1200
    {
        return Err(Error::Channel);
    }
    if !matches!(packet.header.extension_profile, 0xbede | 0x1000) {
        return Err(Error::Channel);
    }
    for id in ids {
        let value = packet.header.get_extension(id).ok_or(Error::Channel)?;
        if value.len() > 23 {
            return Err(Error::Channel);
        }
    }
    use rtc::shared::marshal::MarshalSize;
    let size = packet.marshal_size();
    if size > 1200 {
        return Err(Error::Channel);
    }
    Ok(size)
}

#[cfg(test)]
#[path = "sfu_simulcast_media/tests.rs"]
mod tests;
