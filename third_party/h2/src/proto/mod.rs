mod connection;
mod error;
mod go_away;
mod peer;
mod ping_pong;
mod settings;
mod streams;

pub(crate) use self::connection::{Config, Connection};
pub use self::error::{Error, Initiator};
pub(crate) use self::peer::{Dyn as DynPeer, Peer};
pub(crate) use self::ping_pong::UserPings;
pub(crate) use self::streams::{DynStreams, OpaqueStreamRef, StreamRef, Streams};
pub(crate) use self::streams::{Open, PollReset, Prioritized};

use crate::codec::Codec;

use self::go_away::GoAway;
use self::ping_pong::PingPong;
use self::settings::Settings;

use crate::frame::{self, Frame};

use bytes::Buf;

use std::sync::Arc;
use tokio::io::AsyncWrite;

/// Notified with the number of DATA payload bytes that left a stream's send
/// buffer: they were written, or the queue was cleared. No frame is added.
/// `None` keeps upstream behavior. Aegis uses this to release a process-wide
/// send budget. The hook must not re-enter this connection.
#[derive(Clone)]
pub(crate) struct SendBufferRelease(Option<Arc<dyn Fn(usize) + Send + Sync>>);

impl std::fmt::Debug for SendBufferRelease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendBufferRelease")
            .field("set", &self.0.is_some())
            .finish()
    }
}

impl SendBufferRelease {
    pub(crate) fn none() -> Self {
        Self(None)
    }

    pub(crate) fn new(hook: Arc<dyn Fn(usize) + Send + Sync>) -> Self {
        Self(Some(hook))
    }

    pub(crate) fn call(&self, n: usize) {
        if n == 0 {
            return;
        }
        if let Some(hook) = &self.0 {
            hook(n);
        }
    }
}

pub type PingPayload = [u8; 8];

pub type WindowSize = u32;

// Constants
pub const MAX_WINDOW_SIZE: WindowSize = (1 << 31) - 1; // i32::MAX as u32
pub const DEFAULT_REMOTE_RESET_STREAM_MAX: usize = 20;
pub const DEFAULT_LOCAL_RESET_COUNT_MAX: usize = 1024;
// Approximately the memory occupied by one buffered DATA event. Payloads
// smaller than this consume more internal bookkeeping than useful data.
pub const DEFAULT_DATA_FRAME_OVERHEAD_THRESHOLD: usize = 256;
pub const DEFAULT_DATA_FRAME_BUDGET: usize = DEFAULT_DATA_FRAME_OVERHEAD_THRESHOLD * 100;
// RFC 9113 suggests allowing at minimum 100 streams, it seems reasonable to
// by default allow a portion of that to be remembered as reset for some time.
pub const DEFAULT_RESET_STREAM_MAX: usize = 50;
// RFC 9113#5.4.2 suggests ~1 RTT. We don't track that closely, but use a
// reasonable guess of the average here.
pub const DEFAULT_RESET_STREAM_SECS: u64 = 1;
pub const DEFAULT_MAX_SEND_BUFFER_SIZE: usize = 1024 * 400;
