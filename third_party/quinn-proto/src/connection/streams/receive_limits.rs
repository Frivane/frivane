//! Receive credit is selected by the local stream's initiator and direction.
use super::StreamsState;
use crate::StreamId;
#[cfg(feature = "browser-family-firefox")]
use crate::{Dir, VarInt};

impl StreamsState {
    pub(crate) fn receive_window_for(&self, id: StreamId) -> u64 {
        #[cfg(not(feature = "browser-family-firefox"))]
        let _ = id;
        #[cfg(feature = "browser-family-firefox")]
        if let Some([local, remote, uni]) = self.firefox_receive_windows {
            return match id.dir() {
                Dir::Uni => uni,
                Dir::Bi if id.initiator() == self.side => local,
                Dir::Bi => remote,
            };
        }
        self.stream_receive_window
    }

    #[cfg(feature = "browser-family-firefox")]
    pub(crate) fn set_firefox_receive_windows(&mut self, windows: [VarInt; 3]) {
        self.firefox_receive_windows = Some(windows.map(VarInt::into_inner));
    }
}
