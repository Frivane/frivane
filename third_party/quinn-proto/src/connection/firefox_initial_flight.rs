//! Q3 writer: neqo's first-flight layout, opt-in and client-only. Each
//! packet of the first ClientHello flight carries the CRYPTO chunks the
//! planner (`firefox_initial_plan.rs`) gives it, no PADDING frame, and ends
//! its datagram; the datagram is filled to [`DATAGRAM_LEN`] with zero bytes
//! after the packet. Later Initial packets (acknowledgements, retransmits)
//! take quinn's default path.
use super::super::{FrameStats, SentFrames, SpaceId};
use super::plan::{slices, sni_host};
use super::DATAGRAM_LEN;
use crate::frame;
use bytes::Bytes;
use std::collections::VecDeque;

/// Upper bound of one CRYPTO frame header here: type, offset and length
/// varints of at most two bytes each (a first flight stays below 2^14).
const FRAME_HEADER_BOUND: usize = 5;

/// State of one connection's first flight.
#[derive(Default)]
pub(crate) struct Flight {
    prepared: bool,
    /// CRYPTO frames per planned packet, in send order.
    counts: VecDeque<usize>,
    /// The packet being built carries planned frames.
    shaped: bool,
}

impl Flight {
    /// The packet being built belongs to the first flight: it must end its
    /// datagram.
    pub(crate) fn shaped(&self) -> bool {
        self.shaped
    }

    fn prepare(&mut self, queue: &mut VecDeque<frame::Crypto>, cap: usize) -> Result<(), ()> {
        self.prepared = true;
        if queue.len() != 1 || queue[0].offset != 0 {
            return Err(());
        }
        let limit = cap
            .checked_sub(2 * FRAME_HEADER_BOUND)
            .filter(|limit| *limit > 0)
            .ok_or(())?;
        let hello: Bytes = queue.pop_front().ok_or(())?.data;
        for packet in slices(hello.len(), sni_host(&hello), limit) {
            self.counts.push_back(packet.len());
            for (offset, len) in packet {
                queue.push_back(frame::Crypto {
                    offset: offset as u64,
                    data: hello.slice(offset..offset + len),
                });
            }
        }
        Ok(())
    }
}

/// Whether the packet just finished carried planned frames; clears the mark.
pub(crate) fn take_shaped(flight: Option<&mut Flight>) -> bool {
    flight.is_some_and(|flight| std::mem::take(&mut flight.shaped))
}

/// Fills the datagram that starts at `datagram_start` with zeros after its
/// packet, up to [`DATAGRAM_LEN`] and never past `capacity`.
pub(crate) fn zeros_after_packet(buf: &mut Vec<u8>, datagram_start: usize, capacity: usize) {
    let end = (datagram_start + DATAGRAM_LEN).min(capacity);
    if buf.len() < end {
        buf.resize(end, 0);
    }
}

fn varint_len(value: u64) -> usize {
    match value {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=1_073_741_823 => 4,
        _ => 8,
    }
}

fn header(offset: u64, len: usize) -> usize {
    1 + varint_len(offset) + varint_len(len as u64)
}

/// Writes the next planned packet's CRYPTO frames. `Ok(false)`: not this
/// connection's first flight (quinn's writer runs); `Err`: the first queue
/// is not one ClientHello from offset 0 or no frame fits (the caller refuses
/// the connection rather than send an unshaped flight). A chunk that does
/// not fit is cut, and the rest moves to the next packet in order.
pub(in super::super) fn write_frames(
    flight: Option<&mut Flight>,
    id: SpaceId,
    queue: &mut VecDeque<frame::Crypto>,
    buf: &mut Vec<u8>,
    max: usize,
    stats: &mut FrameStats,
    sent: &mut SentFrames,
) -> Result<bool, ()> {
    let Some(flight) = flight else {
        return Ok(false);
    };
    if id != SpaceId::Initial || queue.is_empty() {
        return Ok(false);
    }
    if !flight.prepared {
        flight.prepare(queue, max.checked_sub(buf.len()).ok_or(())?)?;
    }
    let Some(count) = flight.counts.pop_front() else {
        return Ok(false);
    };
    let mut written = 0;
    let mut any = false;
    while written < count {
        let mut fragment = queue.pop_front().ok_or(())?;
        let room = max.saturating_sub(buf.len());
        let head = header(fragment.offset, fragment.data.len());
        if room <= head {
            queue.push_front(fragment);
            break;
        }
        let n = fragment.data.len().min(room - head);
        let out = frame::Crypto {
            offset: fragment.offset,
            data: fragment.data.split_to(n),
        };
        out.encode(buf);
        stats.crypto += 1;
        sent.retransmits.get_or_create().crypto.push_back(out);
        any = true;
        if !fragment.data.is_empty() {
            fragment.offset += n as u64;
            queue.push_front(fragment);
            break;
        }
        written += 1;
    }
    if !any {
        return Err(());
    }
    if written < count {
        let carry = count - written;
        match flight.counts.front_mut() {
            Some(next) => *next += carry,
            None => flight.counts.push_front(carry),
        }
    }
    flight.shaped = true;
    Ok(true)
}
