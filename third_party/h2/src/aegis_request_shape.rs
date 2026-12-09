//! AEGIS (browser families): opt-in request shape options of the h2 client.
//!
//! Every option is off by default; a client that never sets one writes
//! exactly what this fork wrote before (Chrome's pseudo-header order, the
//! first request on stream 1, the connection-wide HEADERS priority, no stream
//! WINDOW_UPDATE). See `AEGIS-PATCH.md`, "Browser-family request shape".

use crate::frame::{Pseudo, StreamId};
use crate::hpack::Header;
use http::header::HeaderName;

/// One request pseudo-header field.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum PseudoHeaderField {
    /// `:method`
    Method,
    /// `:scheme`
    Scheme,
    /// `:authority`
    Authority,
    /// `:path`
    Path,
}

/// The request pseudo-header order on the wire: each of the four fields once.
/// `:protocol` (extended CONNECT) still follows them, as upstream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PseudoHeaderOrder([PseudoHeaderField; 4]);

impl PseudoHeaderOrder {
    /// `None` unless `fields` holds each field exactly once.
    pub fn new(fields: [PseudoHeaderField; 4]) -> Option<Self> {
        use PseudoHeaderField::*;
        let once = |field: PseudoHeaderField| fields.iter().filter(|f| **f == field).count() == 1;
        (once(Method) && once(Scheme) && once(Authority) && once(Path)).then_some(Self(fields))
    }

    /// The four fields in wire order.
    pub fn fields(&self) -> [PseudoHeaderField; 4] {
        self.0
    }

    /// The next request pseudo-header of `p` in this order, or `None` once
    /// the four are written.
    pub(crate) fn take_next(&self, p: &mut Pseudo) -> Option<Header<Option<HeaderName>>> {
        for field in self.0 {
            let next = match field {
                PseudoHeaderField::Method => p.method.take().map(Header::Method),
                PseudoHeaderField::Scheme => p.scheme.take().map(Header::Scheme),
                PseudoHeaderField::Authority => p.authority.take().map(Header::Authority),
                PseudoHeaderField::Path => p.path.take().map(Header::Path),
            };
            if next.is_some() {
                return next;
            }
        }
        None
    }
}

/// HEADERS PRIORITY for one request: insert it into the request extensions
/// before `SendRequest::send_request`. It overrides
/// `client::Builder::headers_priority` for that request only. `weight` is the
/// wire octet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestPriority {
    /// Stream dependency.
    pub dependency: u32,
    /// Wire weight octet (the browser-visible weight minus one).
    pub weight: u8,
    /// Exclusive flag.
    pub exclusive: bool,
}

impl RequestPriority {
    pub(crate) fn wire(self) -> (u32, u8, bool) {
        (self.dependency, self.weight, self.exclusive)
    }
}

/// Connection-wide options the streams layer applies to every request.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RequestShape {
    pub(crate) pseudo_order: Option<PseudoHeaderOrder>,
    pub(crate) stream_window_increment: Option<u32>,
}

/// The first client stream id: odd and below 2^31.
pub(crate) fn first_stream_id(stream_id: u32) -> Option<StreamId> {
    if stream_id >= (1 << 31) {
        return None;
    }
    let id = StreamId::from(stream_id);
    id.is_client_initiated().then_some(id)
}
