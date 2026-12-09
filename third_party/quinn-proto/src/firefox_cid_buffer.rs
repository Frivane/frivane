//! Keep the upstream inline storage unless the client explicitly opts in.
use super::{CidData, CidQueue, ConnectionId};
use std::ops::{Deref, DerefMut};

#[derive(Debug)]
pub(super) enum CidBuffer {
    Inline([Option<CidData>; CidQueue::LEN]),
    Firefox(Box<[Option<CidData>; 8]>),
}

impl Default for CidBuffer {
    fn default() -> Self {
        Self::Inline([None; CidQueue::LEN])
    }
}

impl CidBuffer {
    pub(super) fn firefox(cid: ConnectionId) -> Self {
        let mut buffer = Box::new([None; 8]);
        buffer[0] = Some((cid, None));
        Self::Firefox(buffer)
    }
}

impl Deref for CidBuffer {
    type Target = [Option<CidData>];
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Inline(buffer) => buffer,
            Self::Firefox(buffer) => buffer.as_ref(),
        }
    }
}

impl DerefMut for CidBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Inline(buffer) => buffer,
            Self::Firefox(buffer) => buffer.as_mut(),
        }
    }
}
