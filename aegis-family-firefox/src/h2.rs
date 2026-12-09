//! Firefox HTTP/2 connection and request shape (spec §2).

use aegis_browser_profile::{H2Plan, Http2Profile, ProfileError, PseudoHeader, RequestKind};

use crate::patches::{
    H2_FIRST_STREAM_ID, H2_PSEUDO_HEADER_ORDER, H2_REQUEST_PRIORITY, H2_STREAM_WINDOW_UPDATE,
};
use crate::{capabilities, require};

/// `:method :path :authority :scheme` in every captured request.
pub(crate) const PSEUDO_ORDER: [PseudoHeader; 4] = [
    PseudoHeader::Method,
    PseudoHeader::Path,
    PseudoHeader::Authority,
    PseudoHeader::Scheme,
];
/// SETTINGS identifiers Firefox sends, ascending.
const SETTINGS_IDS: [u16; 4] = [1, 2, 4, 5];

pub(crate) fn validate(h: &Http2Profile) -> Result<(), ProfileError> {
    require(
        h.settings.iter().map(|(id, _)| *id).eq(SETTINGS_IDS),
        "SETTINGS are 1, 2, 4, 5 in this order",
    )?;
    require(
        h.connection_window_increment > 0,
        "connection WINDOW_UPDATE is measured",
    )?;
    require(
        h.stream_window_increment.is_some(),
        "per-stream WINDOW_UPDATE is measured",
    )?;
    require(
        h.pseudo_header_order == PSEUDO_ORDER,
        "pseudo-headers are m, p, a, s",
    )?;
    require(h.first_stream_id == 3, "Firefox opens requests on stream 3")?;
    for kind in [RequestKind::Navigation, RequestKind::FetchPost] {
        let shape = h.requests.iter().find(|r| r.kind == kind);
        let Some(shape) = shape else {
            return Err(crate::fail("navigation and fetch POST shapes are measured"));
        };
        require(
            shape.accept.is_some(),
            "Accept is measured per request kind",
        )?;
        let Some(priority) = &shape.priority else {
            return Err(crate::fail("Firefox sets the PRIORITY flag on requests"));
        };
        require(
            !priority.exclusive && priority.dependency == 0,
            "Firefox priority is non-exclusive on stream 0",
        )?;
        require(
            shape.header_order.first().map(String::as_str) == Some("user-agent")
                && shape.header_order.last().map(String::as_str) == Some("te"),
            "Firefox headers start with user-agent and end with te",
        )?;
    }
    require(
        h.requests.iter().all(|r| r.kind != RequestKind::Connect),
        "CONNECT is not measured for Firefox",
    )
}

/// Plan for one request kind. A kind without a measured shape (CONNECT)
/// gets no imposed header order and no PRIORITY flag.
pub(crate) fn plan(h: &Http2Profile, kind: RequestKind) -> H2Plan {
    let shape = h.requests.iter().find(|r| r.kind == kind);
    H2Plan {
        settings: h.settings.clone(),
        connection_window_increment: h.connection_window_increment,
        stream_window_increment: h.stream_window_increment,
        pseudo_header_order: h.pseudo_header_order,
        first_stream_id: h.first_stream_id,
        header_order: shape.map(|s| s.header_order.clone()).unwrap_or_default(),
        priority: shape.and_then(|s| s.priority),
        required_stack_patches: capabilities(&[
            H2_PSEUDO_HEADER_ORDER,
            H2_FIRST_STREAM_ID,
            H2_REQUEST_PRIORITY,
            H2_STREAM_WINDOW_UPDATE,
        ]),
    }
}
