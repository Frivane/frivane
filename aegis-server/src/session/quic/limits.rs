use super::*;

pub(super) fn masque_transport_config(
    cfg: &ServerConfig,
) -> anyhow::Result<Arc<quinn::TransportConfig>> {
    let keep_alive = (cfg.transport.quic_keep_alive_interval_ms > 0)
        .then(|| Duration::from_millis(cfg.transport.quic_keep_alive_interval_ms));
    let idle_timeout = (cfg.transport.quic_max_idle_timeout_ms > 0)
        .then(|| Duration::from_millis(cfg.transport.quic_max_idle_timeout_ms));
    if let (Some(keep_alive), Some(idle_timeout)) = (keep_alive, idle_timeout) {
        anyhow::ensure!(
            keep_alive < idle_timeout,
            "transport.quic_keep_alive_interval_ms must be smaller than transport.quic_max_idle_timeout_ms"
        );
    }

    let mut transport = quinn::TransportConfig::default();
    // Quinn cannot change stream credit or the datagram queue per connection.
    // Keep its 100 Mbit/s × 100 ms defaults for both. MAX_DATA bounds the
    // sum of all stream buffers, including the three H3 control/QPACK streams.
    transport
        .receive_window(OPENING_BYTES.into())
        .stream_receive_window(STREAM_BYTES.into())
        .max_concurrent_bidi_streams(4u32.into())
        .max_concurrent_uni_streams(4u32.into())
        .datagram_receive_buffer_size(Some(STREAM_BYTES as usize))
        .send_window(OPENING_BYTES.into())
        .keep_alive_interval(keep_alive);
    transport.max_idle_timeout(
        idle_timeout
            .map(|timeout| timeout.try_into())
            .transpose()
            .context("convert transport.quic_max_idle_timeout_ms to quinn idle timeout")?,
    );
    Ok(Arc::new(transport))
}

const OPENING_BYTES: u32 = 256 * 1024;
const STREAM_BYTES: u32 = 1_250_000;
const STREAMS: u32 = 100;

/// Quinn cannot retract the initial MAX_DATA. Shrinking by that amount
/// withholds replacement credit as H3 consumes it, even for an incomplete
/// frame that has not reached the QPACK field section check yet.
pub(super) fn freeze_credit(conn: &quinn::Connection) {
    conn.set_receive_window(0u32.into());
}

/// Restore Quinn's stream counts and send window. Cap aggregate receive
/// credit at the previous full set of stream windows in both directions.
pub(super) fn promote(conn: &quinn::Connection) {
    conn.set_receive_window((2 * STREAMS * STREAM_BYTES).into());
    conn.set_send_window(u64::from(8 * STREAM_BYTES));
    conn.set_max_concurrent_bi_streams(STREAMS.into());
    conn.set_max_concurrent_uni_streams(STREAMS.into());
}
