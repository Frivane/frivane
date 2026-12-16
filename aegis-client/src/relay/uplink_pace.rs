//! A bulk upload is not paused between writes.
//!
//! x64-live-23 (13 Dec 2026): the gRPC upload loop spent 990–998 ms of every
//! second in the profile's pause after each 10–15 KB write, so an upload on
//! an 11 MB/s link ran at 1.8–3.2 MB/s whatever the network allowed. A real
//! browser or gRPC client with a full send queue writes back to back and lets
//! TCP set the pace; a pause after every chunk of a full queue is itself an
//! unnatural shape. The pauses fit small interactive writes.
//!
//! So after a write the loop looks, without waiting, for bytes the local side
//! has already queued. When there are some (a bulk upload) they are read at
//! once and written next, with no pause. When there are none (the write
//! emptied the queue: interactive traffic) the profile's pause and jitter run
//! as before. The first chunk of a flow always keeps its pause. The profile
//! and its delay ranges are unchanged, and the rule is the same on every
//! system.
use super::policy::{self, RelaySessionProfile};
use futures::FutureExt;
use tokio::io::{AsyncRead, AsyncReadExt};

/// The pacing state of one direction of one flow.
pub(crate) struct UplinkPace {
    first: bool,
}

impl UplinkPace {
    pub(crate) fn new() -> Self {
        Self { first: true }
    }

    /// Bytes the local side has already queued, read into `buf` without
    /// waiting; `None` when nothing is queued or this follows the flow's
    /// first chunk, so the caller pauses. `Some(Ok(0))` is end of stream.
    pub(crate) fn queued<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        buf: &mut [u8],
    ) -> Option<std::io::Result<usize>> {
        if std::mem::take(&mut self.first) {
            return None;
        }
        reader.read(buf).now_or_never()
    }

    /// After a write: the queued bytes read at once (no pause), or the
    /// profile's pause and `None` when the queue is empty.
    pub(crate) async fn after_write<R: AsyncRead + Unpin>(
        &mut self,
        profile: &RelaySessionProfile,
        reader: &mut R,
        buf: &mut [u8],
    ) -> std::io::Result<Option<usize>> {
        if let Some(read) = self.queued(reader, buf) {
            return read.map(Some);
        }
        policy::maybe_delay(profile).await;
        Ok(None)
    }
}

#[cfg(test)]
#[path = "uplink_pace_tests.rs"]
mod tests;
