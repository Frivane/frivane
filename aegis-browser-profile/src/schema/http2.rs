//! HTTP/2 connection and request shapes.

use serde::Deserialize;

use crate::family::RequestKind;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Http2Profile {
    /// Wire order, any IDs (Apple: 2, 4, 3, 9).
    pub settings: Vec<(u16, u32)>,
    /// 0 = no WINDOW_UPDATE.
    pub connection_window_increment: u32,
    /// Firefox: 12451840 right after each HEADERS.
    pub stream_window_increment: Option<u32>,
    pub pseudo_header_order: [PseudoHeader; 4],
    /// v1.1: Chrome and Safari 1, Firefox 3.
    pub first_stream_id: u32,
    /// Only measured kinds; Chrome 157 = [FetchPost].
    pub requests: Vec<RequestShape>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PseudoHeader {
    Method,
    Authority,
    Scheme,
    Path,
}

impl PseudoHeader {
    pub const fn wire_name(self) -> &'static str {
        match self {
            PseudoHeader::Method => ":method",
            PseudoHeader::Authority => ":authority",
            PseudoHeader::Scheme => ":scheme",
            PseudoHeader::Path => ":path",
        }
    }

    pub fn from_wire_name(name: &str) -> Option<Self> {
        match name {
            ":method" => Some(PseudoHeader::Method),
            ":authority" => Some(PseudoHeader::Authority),
            ":scheme" => Some(PseudoHeader::Scheme),
            ":path" => Some(PseudoHeader::Path),
            _ => None,
        }
    }
}

/// The order the vendored h2 writes without a family option.
pub const STOCK_PSEUDO_HEADER_ORDER: [PseudoHeader; 4] = [
    PseudoHeader::Method,
    PseudoHeader::Authority,
    PseudoHeader::Scheme,
    PseudoHeader::Path,
];

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestShape {
    pub kind: RequestKind,
    /// Ordinary headers in wire order.
    pub header_order: Vec<String>,
    /// None = no PRIORITY flag (Apple; CONNECT for everyone).
    pub priority: Option<HeadersPriority>,
    /// v1.1b: measured Accept of this kind (Edge and Opera differ).
    pub accept: Option<String>,
}

/// `weight` is the wire octet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadersPriority {
    pub exclusive: bool,
    pub dependency: u32,
    pub weight: u8,
}

impl Http2Profile {
    pub fn request(&self, kind: RequestKind) -> Option<&RequestShape> {
        self.requests.iter().find(|shape| shape.kind == kind)
    }
}
