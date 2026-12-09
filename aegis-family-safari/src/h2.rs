//! Safari HTTP/2 connection and request shape (measured through WKWebView;
//! URLSession sends the same SETTINGS and window).

use aegis_browser_profile::{H2Plan, Http2Profile, ProfileError, PseudoHeader, RequestKind};

use crate::require;

/// `:method :scheme :path :authority` in every captured request.
pub const PSEUDO_ORDER: [PseudoHeader; 4] = [
    PseudoHeader::Method,
    PseudoHeader::Scheme,
    PseudoHeader::Path,
    PseudoHeader::Authority,
];

/// h2 fork: SETTINGS written as an ordered list, including ID 9
/// (`patches/h2-settings-wire-order.diff`).
pub const PATCH_H2_SETTINGS_WIRE_ORDER: &str = "AEGIS-PATCH-PENDING:h2/settings-wire-order";
/// h2 fork: pseudo-header order as a parameter (shared with Firefox).
pub const PATCH_H2_PSEUDO_ORDER: &str = "AEGIS-PATCH-PENDING:h2/pseudo-header-order";

pub(crate) fn validate(h: &Http2Profile) -> Result<(), ProfileError> {
    let ids: Vec<u16> = h.settings.iter().map(|(id, _)| *id).collect();
    require(
        ids.iter()
            .enumerate()
            .all(|(at, id)| !ids[..at].contains(id)),
        "SETTINGS IDs do not repeat",
    )?;
    require(
        ids.contains(&9),
        "Apple sends SETTINGS_NO_RFC7540_PRIORITIES (9)",
    )?;
    require(
        h.connection_window_increment > 0,
        "connection WINDOW_UPDATE is measured",
    )?;
    require(
        h.stream_window_increment.is_none(),
        "Apple sends no per-stream WINDOW_UPDATE",
    )?;
    require(
        h.pseudo_header_order == PSEUDO_ORDER,
        "pseudo-headers are m, s, p, a",
    )?;
    require(h.first_stream_id == 1, "Apple opens requests on stream 1")?;
    for kind in [RequestKind::Navigation, RequestKind::FetchPost] {
        let Some(shape) = h.requests.iter().find(|r| r.kind == kind) else {
            return Err(crate::fail("navigation and fetch POST shapes are measured"));
        };
        require(
            shape.priority.is_none(),
            "Apple sets no PRIORITY flag; RFC 9218 header instead",
        )?;
        let names = &shape.header_order;
        require(
            names
                .iter()
                .enumerate()
                .all(|(at, n)| !n.starts_with(':') && !names[..at].contains(n)),
            "header order repeats a name or lists a pseudo-header",
        )?;
        require(
            names.iter().any(|n| n == "priority") && names.iter().any(|n| n == "user-agent"),
            "header order carries priority and user-agent",
        )?;
    }
    require(
        h.requests
            .iter()
            .all(|r| matches!(r.kind, RequestKind::Navigation | RequestKind::FetchPost)),
        "only navigation and fetch POST are measured for Safari",
    )
}

/// Plan for one request kind. A kind without a measured shape (CONNECT)
/// gets no imposed header order and no PRIORITY flag.
pub(crate) fn plan(h: &Http2Profile, kind: RequestKind) -> H2Plan {
    let shape = h.requests.iter().find(|r| r.kind == kind);
    let mut required_stack_patches = vec![PATCH_H2_SETTINGS_WIRE_ORDER.to_owned()];
    if h.pseudo_header_order
        != [
            PseudoHeader::Method,
            PseudoHeader::Authority,
            PseudoHeader::Scheme,
            PseudoHeader::Path,
        ]
    {
        required_stack_patches.push(PATCH_H2_PSEUDO_ORDER.to_owned());
    }
    H2Plan {
        settings: h.settings.clone(),
        connection_window_increment: h.connection_window_increment,
        stream_window_increment: h.stream_window_increment,
        first_stream_id: h.first_stream_id,
        pseudo_header_order: h.pseudo_header_order,
        header_order: shape.map(|s| s.header_order.clone()).unwrap_or_default(),
        priority: shape.and_then(|s| s.priority),
        required_stack_patches,
    }
}
