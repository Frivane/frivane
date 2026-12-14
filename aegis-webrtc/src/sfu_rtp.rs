//! VP8 RTP for one D6 video frame, in the shape Chrome puts on the wire.
//!
//! The stock webrtc-rs payloader fills each packet to the MTU and leaves a
//! short tail, then `TrackLocalStaticSample` writes that burst at once.
//! Chrome's packetizer (`RtpPacketizer::SplitAboutEqually`) divides the frame
//! into nearly equal payloads, and its pacer (`kDefaultPaceMultiplier` 2.5)
//! sends them across `frame_interval / 2.5`, still inside the frame slot.
//!
//! The RTP header is 12 bytes plus the transport-cc and dependency-descriptor
//! block. The whole packet stays at most 1200, the MTU the stock packetizer
//! used. The 23-byte descriptor structure is attached only to the keyframe
//! that opens the stream or answers PLI or FIR, as Chrome does. Every other
//! frame follows Chrome's captured L1T3 cycle (`chrome_rtp`). The
//! VP8 payload descriptor
//! matches webrtc-rs with a picture id on every packet, so the existing
//! depacketizer and frame assembler accept the bytes unchanged.

use bytes::Bytes;
use rtc::rtp::Header;
use rtc::rtp::Packet;
use std::collections::VecDeque;
use std::time::Duration;

/// RTP header plus VP8 payload. The same cap `new_packetizer` applies.
pub const RTP_PACKET_BYTES: usize = 1200;
const RTP_HEADER_BYTES: usize = 12;
const MAX_PAYLOAD: usize = RTP_PACKET_BYTES - RTP_HEADER_BYTES;
const VIDEO_CLOCK: f64 = 90_000.0;

/// One encoded frame, ready to send. `offsets[i]` is how long after the
/// frame's first packet packet `i` may leave. The first offset is zero.
pub struct PacedFrame {
    pub packets: Vec<Packet>,
    pub offsets: Vec<Duration>,
    /// The first packet carries the 23-byte dependency structure.
    pub structure: bool,
}

/// Явная идентичность RTP-потока из отдельно проверенного SDP/capture.
/// Конструктор проверяет форму, но не квалифицирует Chrome profile и не
/// разрешает сеть. Legacy single-stream caller её автоматически не получает.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RtpStreamIdentity {
    pub(crate) mid: String,
    pub(crate) rid: String,
    pub(crate) extension_order: [u8; 4],
}

impl RtpStreamIdentity {
    pub fn new(mid: &str, rid: &str, extension_order: [u8; 4]) -> crate::Result<Self> {
        let valid = |value: &str| {
            !value.is_empty()
                && value.len() <= 16
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        };
        let mut ids = extension_order;
        ids.sort_unstable();
        if !valid(mid) || !valid(rid) || ids != [4, 9, 10, 13] {
            return Err(crate::Error::Configuration);
        }
        Ok(Self {
            mid: mid.to_owned(),
            rid: rid.to_owned(),
            extension_order,
        })
    }

    fn block_bytes(&self, descriptor_bytes: usize) -> usize {
        let element_header = if descriptor_bytes > 16 { 2 } else { 1 };
        let bytes = 4 * element_header + 2 + descriptor_bytes + self.mid.len() + self.rid.len();
        4 + bytes.div_ceil(4) * 4
    }
}

/// Sequence, timestamp, VP8 picture id and DD frame number for one video track.
#[derive(Clone)]
pub struct Vp8RtpSender {
    ssrc: u32,
    payload_type: u8,
    sequence: u16,
    timestamp: u32,
    picture_id: u16,
    /// Independent 16-bit dependency-descriptor frame number, not VP8's 15
    /// bits. It steps by [`crate::chrome_rtp::CHROME_FRAME_NUMBER_STEP`].
    dd_frame_number: u16,
    /// Transport-wide sequence in extension id 4. One step per RTP packet.
    transport_sequence: u16,
    /// The next keyframe carries the 23-byte structure. Set for the first
    /// frame and after PLI or FIR. A filler does not clear it.
    structure_due: bool,
    /// Frames since the last structure keyframe: the next
    /// [`crate::chrome_rtp::CHROME_L1T3_CYCLE`] entry.
    cycle_position: usize,
    stream_identity: Option<RtpStreamIdentity>,
    candidate_reserve: usize,
}

impl Vp8RtpSender {
    pub fn new(ssrc: u32, payload_type: u8) -> Self {
        Self {
            ssrc,
            payload_type,
            sequence: rand::random(),
            timestamp: rand::random(),
            picture_id: 0,
            // Chrome's captured dependency-descriptor frame numbers start at 1.
            dd_frame_number: 1,
            transport_sequence: rand::random(),
            structure_due: true,
            cycle_position: 0,
            stream_identity: None,
            candidate_reserve: 0,
        }
    }

    /// Только форма потока; выбор measured simulcast roster остаётся у caller.
    pub fn with_stream_identity(
        ssrc: u32,
        payload_type: u8,
        identity: RtpStreamIdentity,
    ) -> crate::Result<Self> {
        if ssrc == 0 || !(96..=127).contains(&payload_type) {
            return Err(crate::Error::Configuration);
        }
        let mut sender = Self::new(ssrc, payload_type);
        sender.stream_identity = Some(identity);
        Ok(sender)
    }

    /// A PLI or FIR is waiting for the next keyframe to carry the structure.
    pub(crate) fn structure_requested(&self) -> bool {
        self.structure_due
    }

    /// The next keyframe carries the dependency structure again. PLI and FIR
    /// call this; nothing else repeats the structure.
    pub fn request_structure(&mut self) {
        self.structure_due = true;
    }

    pub(crate) fn candidate_clock(
        &mut self,
        frame: u16,
        timestamp: u32,
        reserve: usize,
    ) -> crate::Result<()> {
        if reserve > 128 {
            return Err(crate::Error::Configuration);
        }
        self.dd_frame_number = frame;
        self.timestamp = timestamp;
        self.transport_sequence = 0; // Candidate scheduler assigns global TCC in final send order.
        self.candidate_reserve = reserve;
        Ok(())
    }

    /// Packetize `frame` and schedule its packets inside `interval`.
    ///
    /// `interval` is the capture slot until the next frame. Packets leave at
    /// 2.5 times the media rate, so the last one is sent before the next slot.
    pub fn packetize(&mut self, frame: &[u8], interval: Duration) -> crate::Result<PacedFrame> {
        if frame.is_empty() || frame.len() > 1024 * 1024 {
            return Err(crate::Error::Channel);
        }
        use crate::chrome_rtp::{
            DescriptorForm, CHROME_L1T3_CYCLE, CYCLE_EXTENSION_BLOCK_BYTES,
            KEYFRAME_TAIL_EXTENSION_BLOCK_BYTES, STRUCTURE_EXTENSION_BLOCK_BYTES,
        };
        let descriptor = descriptor_len(self.picture_id);
        let keyframe = crate::sfu_vp8::Vp8GridCodec::is_keyframe(frame);
        // The structure is plaintext. It goes out on the keyframe that opens
        // the stream or answers PLI or FIR, never on a filler, which leaves
        // the request pending.
        let refresh = keyframe && self.structure_due;
        let cycle = CHROME_L1T3_CYCLE[self.cycle_position % CHROME_L1T3_CYCLE.len()];
        // The stock room is header plus payload. The extension block comes
        // out of that room so the packet stays inside `RTP_PACKET_BYTES`.
        let (block, extra) = if let Some(identity) = &self.stream_identity {
            if refresh {
                let tail = identity.block_bytes(3);
                (tail, identity.block_bytes(23) - tail)
            } else {
                (identity.block_bytes(6), 0)
            }
        } else if refresh {
            (
                KEYFRAME_TAIL_EXTENSION_BLOCK_BYTES,
                STRUCTURE_EXTENSION_BLOCK_BYTES - KEYFRAME_TAIL_EXTENSION_BLOCK_BYTES,
            )
        } else {
            (CYCLE_EXTENSION_BLOCK_BYTES, 0)
        };
        let max_media = MAX_PAYLOAD - block - self.candidate_reserve;
        let max_fragment = max_media
            .checked_sub(descriptor)
            .ok_or(crate::Error::Channel)?;
        if max_fragment == 0 {
            return Err(crate::Error::Channel);
        }
        let mut fragments = fragment_sizes(
            frame
                .len()
                .checked_add(extra)
                .ok_or(crate::Error::Channel)?,
            max_fragment,
        );
        fragments[0] -= extra;
        let offsets = pace_offsets(fragments.len(), interval);
        let mut packets = Vec::with_capacity(fragments.len());
        let mut cursor = 0usize;
        let mut transport_sequence = self.transport_sequence;
        for (index, size) in fragments.iter().copied().enumerate() {
            let mut payload = Vec::with_capacity(descriptor + size);
            write_descriptor(&mut payload, self.picture_id, index == 0);
            payload.extend_from_slice(&frame[cursor..cursor + size]);
            cursor += size;
            let sequence = self.sequence;
            self.sequence = self.sequence.wrapping_add(1);
            let mut header = Header {
                version: 2,
                marker: index + 1 == fragments.len(),
                payload_type: self.payload_type,
                sequence_number: sequence,
                timestamp: self.timestamp,
                ssrc: self.ssrc,
                ..Header::default()
            };
            let form = match (refresh, index) {
                (true, 0) => DescriptorForm::Structure,
                (true, _) => DescriptorForm::KeyframeTail,
                (false, _) => DescriptorForm::Cycle(cycle),
            };
            if let Some(identity) = &self.stream_identity {
                crate::chrome_rtp::attach_stream_extensions(
                    &mut header,
                    transport_sequence,
                    self.dd_frame_number,
                    (index == 0, index + 1 == fragments.len()),
                    form,
                    identity,
                )
                .map_err(|_| crate::Error::Channel)?;
            } else {
                crate::chrome_rtp::attach_publisher_extensions(
                    &mut header,
                    transport_sequence,
                    self.dd_frame_number,
                    index == 0,
                    index + 1 == fragments.len(),
                    form,
                )
                .map_err(|_| crate::Error::Channel)?;
            }
            transport_sequence = transport_sequence.wrapping_add(1);
            packets.push(Packet {
                header,
                payload: Bytes::from(payload),
            });
        }
        self.transport_sequence = transport_sequence;
        if refresh {
            self.structure_due = false;
            self.cycle_position = 0;
        } else {
            self.cycle_position = (self.cycle_position + 1) % CHROME_L1T3_CYCLE.len();
        }
        self.picture_id = self.picture_id.wrapping_add(1) & 0x7FFF;
        self.dd_frame_number = self
            .dd_frame_number
            .wrapping_add(crate::chrome_rtp::CHROME_FRAME_NUMBER_STEP);
        self.timestamp = self.timestamp.wrapping_add(samples_for(interval));
        Ok(PacedFrame {
            packets,
            offsets,
            structure: refresh,
        })
    }
}

/// RTP packets waiting for their send time. The queue is bounded so a stalled
/// writer cannot accumulate a call. `T` is the packet; the due time is tokio's
/// clock, which tests can pause.
pub struct PaceQueue<T> {
    items: VecDeque<(tokio::time::Instant, T)>,
}

/// One largest encoded frame (1 MiB of ~1180-byte payloads) and no second
/// frame behind it. The pump does not packetize the next slot until this
/// queue is empty.
const PACE_BOUND: usize = 1024;

impl<T> PaceQueue<T> {
    pub fn new() -> Self {
        Self {
            items: VecDeque::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn next_due(&self) -> Option<tokio::time::Instant> {
        self.items.front().map(|(due, _)| *due)
    }

    /// Schedule `items` at `offsets` from now. The first offset is zero.
    /// More than [`PACE_BOUND`] packets in total is refused and nothing is
    /// added.
    pub fn push_scheduled(
        &mut self,
        offsets: &[Duration],
        items: impl IntoIterator<Item = T>,
    ) -> Result<(), ()> {
        let now = tokio::time::Instant::now();
        let batch: Vec<(tokio::time::Instant, T)> = offsets
            .iter()
            .zip(items)
            .map(|(offset, item)| (now + *offset, item))
            .collect();
        if batch.len() != offsets.len() || self.items.len() + batch.len() > PACE_BOUND {
            return Err(());
        }
        self.items.extend(batch);
        Ok(())
    }

    /// The earliest packet, if its send time has arrived.
    pub fn pop_due(&mut self) -> Option<T> {
        let due = self.next_due()?;
        if tokio::time::Instant::now() < due {
            return None;
        }
        self.items.pop_front().map(|(_, item)| item)
    }
}

impl<T> Default for PaceQueue<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// 7-bit picture id below 128, 15-bit from there. Same rule as webrtc-rs.
fn descriptor_len(picture_id: u16) -> usize {
    if picture_id < 128 {
        3
    } else {
        4
    }
}

fn write_descriptor(out: &mut Vec<u8>, picture_id: u16, start: bool) {
    let mut first = 0x80u8;
    if start {
        first |= 0x10;
    }
    out.push(first);
    out.push(0x80);
    if picture_id < 128 {
        out.push((picture_id & 0x7F) as u8);
    } else {
        out.push(0x80 | ((picture_id >> 8) & 0x7F) as u8);
        out.push((picture_id & 0xFF) as u8);
    }
}

/// Split `media` into the fewest pieces that fit `max_fragment`, as equal as
/// the byte count allows. Sizes differ by at most one.
fn fragment_sizes(media: usize, max_fragment: usize) -> Vec<usize> {
    if media <= max_fragment {
        return vec![media];
    }
    let count = media.div_ceil(max_fragment);
    let base = media / count;
    let extra = media % count;
    (0..count)
        .map(|index| if index < extra { base + 1 } else { base })
        .collect()
}

/// Chrome's default pace: the frame's packets occupy `interval / 2.5`.
pub(crate) fn pace_offsets(count: usize, interval: Duration) -> Vec<Duration> {
    if count <= 1 || interval.is_zero() {
        return vec![Duration::ZERO; count];
    }
    let window = interval.saturating_mul(2) / 5;
    (0..count)
        .map(|index| window.saturating_mul(index as u32) / count as u32)
        .collect()
}

fn samples_for(interval: Duration) -> u32 {
    let samples = interval.as_secs_f64() * VIDEO_CLOCK;
    if samples <= 0.0 {
        0
    } else if samples >= u32::MAX as f64 {
        u32::MAX
    } else {
        samples as u32
    }
}

#[cfg(test)]
mod tests;
