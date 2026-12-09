//! Explicit QUIC v2 support (RFC 9369), without compatible version switching.
//!
//! A v2 client advertises only its chosen version. VN remains a terminal
//! error; it never authorizes another connection or a downgrade.
use bytes::{Buf, BufMut};
use crate::{
    coding::BufMutExt,
    transport_parameters::{Error, TransportParameters},
    Side, TransportError,
};

/// QUIC v1 (RFC 9000).
pub const V1: u32 = 1;
/// QUIC v2 (RFC 9369).
pub const V2: u32 = 0x6b33_43cf;
/// RFC 9369 §3.3.3 Retry integrity key.
pub const RETRY_KEY_V2: [u8; 16] = [
    0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92,
];
/// RFC 9369 §3.3.3 Retry integrity nonce.
pub const RETRY_NONCE_V2: [u8; 12] = [
    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
];

pub(crate) fn encode_long(first: u8, version: u32) -> u8 {
    if version != V2 {
        return first;
    }
    (first & !0x30) | (((first >> 4).wrapping_add(1) & 3) << 4)
}
pub(crate) fn decode_long(first: u8, version: u32) -> u8 {
    if version != V2 {
        return first;
    }
    (first & !0x30) | (((first >> 4).wrapping_sub(1) & 3) << 4)
}

/// Only the semantic fields needed for independent connections are retained.
/// Unknown available versions are parsed and checked, then ignored.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct Information {
    chosen: u32,
    chosen_available: bool,
    v1: bool,
    v2: bool,
}
impl Information {
    pub(crate) fn write(self, w: &mut impl BufMut) {
        w.write_var(0x11);
        w.write_var(4 + 4 * (u64::from(self.v1) + u64::from(self.v2)));
        w.put_u32(self.chosen);
        if self.v1 {
            w.put_u32(V1);
        }
        if self.v2 {
            w.put_u32(V2);
        }
    }

    pub(crate) fn read(r: &mut impl Buf, len: usize, out: &mut Option<Self>) -> Result<(), Error> {
        if out.is_some() || len < 4 || len % 4 != 0 {
            return Err(Error::Malformed);
        }
        let chosen = r.get_u32();
        if chosen == 0 {
            return Err(Error::Malformed);
        }
        let mut info = Self {
            chosen,
            chosen_available: false,
            v1: false,
            v2: false,
        };
        for _ in 1..len / 4 {
            let version = r.get_u32();
            if version == 0 {
                return Err(Error::Malformed);
            }
            info.chosen_available |= version == chosen;
            info.v1 |= version == V1;
            info.v2 |= version == V2;
        }
        *out = Some(info);
        Ok(())
    }
}

pub(crate) fn configure(
    params: &mut TransportParameters,
    version: u32,
    supported_versions: &[u32],
    side: Side,
) {
    let server = side.is_server();
    if version == V2 || (version == V1 && server && supported_versions.contains(&V2)) {
        params.version_information = Some(Information {
            chosen: version,
            chosen_available: true,
            v1: if server {
                supported_versions.contains(&V1)
            } else {
                version == V1
            },
            v2: if server {
                supported_versions.contains(&V2)
            } else {
                version == V2
            },
        });
    }
}

pub(crate) fn validate(
    params: &TransportParameters,
    version: u32,
    side: Side,
) -> Result<(), TransportError> {
    match params.version_information {
        None if version == V2 => Err(TransportError::VERSION_NEGOTIATION_ERROR(
            "missing version information",
        )),
        Some(info) if side.is_server() && !info.chosen_available => {
            Err(TransportError::TRANSPORT_PARAMETER_ERROR(
                "chosen version absent from available versions",
            ))
        }
        Some(info) if info.chosen != version => Err(TransportError::VERSION_NEGOTIATION_ERROR(
            "chosen version differs from packet version",
        )),
        _ => Ok(()),
    }
}

pub(crate) fn token_namespace(server_name: &str, version: u32) -> String {
    if version == V2 {
        format!("quic-v2:{server_name}")
    } else {
        server_name.into()
    }
}

pub(crate) fn token_aad(version: u32) -> &'static [u8] {
    if version == V2 {
        b"quic-v2"
    } else {
        &[]
    }
}

#[cfg(test)]
#[path = "version_tests.rs"]
mod tests;

pub(crate) fn accepts_packet(bytes: &[u8], version: u32) -> bool {
    if bytes.first().is_none_or(|first| first & 0x80 == 0) {
        return true;
    }
    let Some(wire) = bytes.get(1..5) else {
        return false;
    };
    // Version Negotiation is handled separately and cannot switch versions.
    wire == [0; 4] || wire == version.to_be_bytes()
}
