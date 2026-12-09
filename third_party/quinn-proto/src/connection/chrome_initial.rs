//! AEGIS-owned Chrome-157 fresh-client framing, derived from wire invariants.
//! No Chromium implementation is included. Default/server behavior is unchanged.
use super::{Connection, ConnectionError, SpaceId, Timer};
use crate::{
    ConnectionId, Duration, Instant, TransportError, TransportErrorCode,
    config::TransportConfig,
    frame::{self, Close},
};
use bytes::{Bytes, BytesMut};
use rand::{CryptoRng, Rng};
use std::{collections::VecDeque, sync::Arc};

#[path = "chrome_initial_chaos.rs"]
mod chaos;
#[path = "chrome_initial_plan.rs"]
mod plan;
pub(crate) const DCID_LEN: usize = 8;
pub(crate) const DATAGRAM: u16 = 1250;

pub(super) fn transport(config: Arc<TransportConfig>, enabled: bool) -> Arc<TransportConfig> {
    if !enabled {
        return config;
    }
    // `TransportConfig` is not `Clone` upstream; copy it field by field here so the
    // public type and every other consumer stay unchanged. A new upstream field makes
    // this literal fail to compile, which forces a review of the opt-in copy.
    let c = &*config;
    Arc::new(TransportConfig {
        #[cfg(feature = "browser-family-firefox")]
        firefox_active_connection_id_limit: c.firefox_active_connection_id_limit,
        #[cfg(feature = "browser-family-firefox")]
        firefox_receive_limits: c.firefox_receive_limits,
        max_concurrent_bidi_streams: c.max_concurrent_bidi_streams,
        max_concurrent_uni_streams: c.max_concurrent_uni_streams,
        max_idle_timeout: c.max_idle_timeout,
        stream_receive_window: c.stream_receive_window,
        receive_window: c.receive_window,
        send_window: c.send_window,
        send_fairness: c.send_fairness,
        packet_threshold: c.packet_threshold,
        time_threshold: c.time_threshold,
        initial_rtt: Duration::from_millis(100),
        initial_mtu: DATAGRAM,
        min_mtu: DATAGRAM,
        mtu_discovery_config: c.mtu_discovery_config.clone(),
        pad_to_mtu: c.pad_to_mtu,
        ack_frequency_config: c.ack_frequency_config.clone(),
        persistent_congestion_threshold: c.persistent_congestion_threshold,
        keep_alive_interval: c.keep_alive_interval,
        crypto_buffer_size: c.crypto_buffer_size,
        allow_spin: c.allow_spin,
        datagram_receive_buffer_size: c.datagram_receive_buffer_size,
        datagram_send_buffer_size: c.datagram_send_buffer_size,
        #[cfg(test)]
        deterministic_packet_numbers: c.deterministic_packet_numbers,
        congestion_controller_factory: c.congestion_controller_factory.clone(),
        enable_segmentation_offload: c.enable_segmentation_offload,
        qlog_sink: c.qlog_sink.clone(),
    })
}

#[derive(Default)]
pub(super) struct Flight {
    prepared: bool,
    counts: VecDeque<usize>,
}
pub(super) struct Encoded {
    pub bytes: Vec<u8>,
    pub crypto: Vec<frame::Crypto>,
    pub pings: usize,
}

pub(super) fn write_frames(
    flight: Option<&mut Flight>,
    id: SpaceId,
    queue: &mut VecDeque<frame::Crypto>,
    buf: &mut Vec<u8>,
    max: usize,
    rng: &mut rand::rngs::StdRng,
    stats: &mut super::FrameStats,
    sent: &mut super::SentFrames,
) -> Result<bool, ()> {
    let Some(flight) = flight else {
        return Ok(false);
    };
    if id != SpaceId::Initial || queue.is_empty() {
        return Ok(false);
    }
    let encoded = flight.write(queue, max.checked_sub(buf.len()).ok_or(())?, rng)?;
    buf.extend_from_slice(&encoded.bytes);
    stats.crypto += encoded.crypto.len() as u64;
    stats.ping += encoded.pings as u64;
    sent.non_retransmits |= encoded.pings > 0;
    sent.retransmits
        .get_or_create()
        .crypto
        .extend(encoded.crypto);
    Ok(true)
}

impl Flight {
    pub(super) fn write<R: Rng + CryptoRng>(
        &mut self,
        queue: &mut VecDeque<frame::Crypto>,
        cap: usize,
        rng: &mut R,
    ) -> Result<Encoded, ()> {
        if !(32..=1215).contains(&cap) {
            return Err(());
        }
        if !self.prepared {
            if cap != 1215 || queue.len() != 1 || queue[0].offset != 0 {
                return Err(());
            }
            let packets = plan::partition(&queue[0].data, rng)?;
            self.counts = packets.iter().map(Vec::len).collect();
            queue.clear();
            queue.extend(packets.into_iter().flatten());
            self.prepared = true;
        }
        let mut base = Vec::new();
        if let Some(count) = self.counts.pop_front() {
            for _ in 0..count {
                base.push(queue.pop_front().ok_or(())?);
            }
        } else {
            coalesce(queue);
            let mut used = 0;
            while let Some(front) = queue.front() {
                let header = plan::header(front.offset as usize, front.data.len());
                if cap.saturating_sub(used) <= header {
                    break;
                }
                let mut fragment = queue.pop_front().ok_or(())?;
                let n = fragment.data.len().min(cap - used - header);
                let sent = frame::Crypto {
                    offset: fragment.offset,
                    data: fragment.data.split_to(n),
                };
                used += n + plan::header(sent.offset as usize, n);
                base.push(sent);
                if !fragment.data.is_empty() {
                    fragment.offset += n as u64;
                    queue.push_front(fragment);
                    break;
                }
            }
        }
        chaos::encode(base, cap, rng)
    }
}

/// Rejoin queued retransmit fragments into contiguous ranges, so a probe is cut
/// from the original ranges again instead of accumulating every earlier split.
fn coalesce(queue: &mut VecDeque<frame::Crypto>) {
    if queue.len() < 2 {
        return;
    }
    let mut parts = queue.drain(..).collect::<Vec<_>>();
    parts.sort_by_key(|f| f.offset);
    let mut out: Vec<(u64, BytesMut)> = Vec::new();
    for f in parts {
        let end = f.offset + f.data.len() as u64;
        match out.last_mut() {
            Some((start, data)) if f.offset <= *start + data.len() as u64 => {
                let have = *start + data.len() as u64;
                if end > have {
                    data.extend_from_slice(&f.data[(have - f.offset) as usize..]);
                }
            }
            _ => out.push((f.offset, BytesMut::from(&f.data[..]))),
        }
    }
    queue.extend(out.into_iter().map(|(offset, data)| frame::Crypto {
        offset,
        data: data.freeze(),
    }));
}

impl Connection {
    pub(super) fn arm_chrome_initial(
        &mut self,
        now: Instant,
        dcid: ConnectionId,
        scid: ConnectionId,
        version: u32,
    ) -> bool {
        if self.chrome_initial.is_none() {
            return true;
        }
        if dcid.len() != DCID_LEN
            || !scid.is_empty()
            || !matches!(version, crate::version::V1 | crate::version::V2)
        {
            self.kill(TransportError::PROTOCOL_VIOLATION("Chrome Initial endpoint refused").into());
            return false;
        }
        self.spaces[SpaceId::Initial].next_packet_number = 1;
        self.timers
            .set(Timer::ChromeInitialDeadline, now + Duration::from_secs(4));
        true
    }

    pub(super) fn expire_chrome_initial(&mut self, now: Instant) {
        if self.chrome_initial.is_none() || self.total_authed_packets != 0 || self.state.is_closed()
        {
            return;
        }
        self.close_inner(
            now,
            Close::Connection(frame::ConnectionClose {
                error_code: TransportErrorCode::NO_ERROR,
                frame_type: None,
                reason: Bytes::new(),
            }),
        );
        self.error = Some(ConnectionError::TimedOut);
    }
}

#[cfg(test)]
#[path = "chrome_initial_tests.rs"]
mod tests;
