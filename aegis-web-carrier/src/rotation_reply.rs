//! Explicit pre-commit refusals. Transport errors never authorize replay.
use std::{fmt, io};

pub(crate) const HEADER: &str = "aegis-rotation";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    Uncommitted,
    Required,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Uncommitted => "TCP rotation response does not fit; frame was not committed",
            Self::Required => "TCP rotation negotiation required by server",
        })
    }
}
impl std::error::Error for Refusal {}

pub(crate) fn error(refusal: Refusal) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, refusal)
}

pub(crate) fn refusal(error: &io::Error) -> Option<Refusal> {
    error.get_ref()?.downcast_ref::<Refusal>().copied()
}

pub(crate) fn response(status: http::StatusCode, headers: &http::HeaderMap) -> Option<io::Error> {
    match (status.as_u16(), headers.get(HEADER)?.to_str().ok()?) {
        (409, "uncommitted") => Some(error(Refusal::Uncommitted)),
        (426, "required") => Some(error(Refusal::Required)),
        _ => None,
    }
}

/// One bounded DATA frame and its protocol header, fresh response HEADERS,
/// and rustls records (default 16 KiB record size, TLS 1.2/1.3, no padding).
/// Even separate writes of each H2 header/block/body need at most four
/// records. Reserve pending tickets, SETTINGS and ACKs as well.
pub(crate) fn reply_bound(payload: usize) -> usize {
    const HPACK: usize = 256;
    const H2_HEADERS: usize = 2 * 9;
    const TLS_EXPANSION: usize = 4 * (5 + 8 + 16);
    const CONTROL: usize = 1024;
    crate::protocol::RESPONSE_HEADER + payload + HPACK + H2_HEADERS + TLS_EXPANSION + CONTROL
}
