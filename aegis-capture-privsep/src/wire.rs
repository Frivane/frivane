//! Fixed binary frames between the privileged capture owner and the worker.
//!
//! Every frame has an exact length for its kind, a four-byte magic and one
//! version byte. Decoders refuse trailing or missing bytes, unknown kinds,
//! zero generations and malformed addresses; nothing is parsed with a
//! variable-length text grammar.

use crate::MAX_PINNED;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};

pub const VERSION: u8 = 1;
/// `AECQ`, version, generation, interface field.
pub const REQUEST_LEN: usize = 4 + 1 + 8 + 16;
/// `AECO`, version, generation, IPv4 address, port.
pub const ORIGIN_QUERY_LEN: usize = 4 + 1 + 8 + 4 + 2;
/// `AECA`, version, found flag, IPv4 address, port.
pub const ORIGIN_REPLY_LEN: usize = 4 + 1 + 1 + 4 + 2;
/// `AECR`, version, refusal code.
pub const REFUSAL_LEN: usize = 4 + 1 + 1;
/// `AECG`, version, generation, interface field, ifindex, pinned count.
pub const GRANT_FIXED_LEN: usize = 4 + 1 + 8 + 16 + 4 + 1;
pub const MAX_REPLY_LEN: usize = GRANT_FIXED_LEN + 16 * MAX_PINNED;
pub const MAX_MESSAGE_LEN: usize = REQUEST_LEN;

const REQUEST_MAGIC: [u8; 4] = *b"AECQ";
const ORIGIN_QUERY_MAGIC: [u8; 4] = *b"AECO";
const GRANT_MAGIC: [u8; 4] = *b"AECG";
const ORIGIN_REPLY_MAGIC: [u8; 4] = *b"AECA";
const REFUSAL_MAGIC: [u8; 4] = *b"AECR";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    Length,
    Magic,
    Version,
    InterfaceName,
    Generation,
    InterfaceIndex,
    PinnedCount,
    PinnedAddress,
    Refusal,
    Port,
    Origin,
}

impl fmt::Display for WireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Length => "frame length",
            Self::Magic => "frame kind",
            Self::Version => "frame version",
            Self::InterfaceName => "interface name",
            Self::Generation => "grant generation",
            Self::InterfaceIndex => "interface index",
            Self::PinnedCount => "pinned exclude count",
            Self::PinnedAddress => "pinned exclude address",
            Self::Refusal => "refusal code",
            Self::Port => "port",
            Self::Origin => "original destination",
        };
        write!(formatter, "capture grant frame refused: {text}")
    }
}

impl std::error::Error for WireError {}

/// A Linux interface name the kernel accepts for an AEGIS-owned TUN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfName(String);

impl IfName {
    pub fn new(name: &str) -> Result<Self, WireError> {
        if name.is_empty()
            || name.len() > 15
            || matches!(name, "." | "..")
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(WireError::InterfaceName);
        }
        Ok(Self(name.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The `struct ifreq` name field: the name and NUL padding to 16 bytes.
    pub fn to_field(&self) -> [u8; 16] {
        let mut field = [0u8; 16];
        field[..self.0.len()].copy_from_slice(self.0.as_bytes());
        field
    }

    pub fn from_field(field: &[u8]) -> Result<Self, WireError> {
        if field.len() != 16 {
            return Err(WireError::Length);
        }
        let end = field
            .iter()
            .position(|byte| *byte == 0)
            .ok_or(WireError::InterfaceName)?;
        if field[end..].iter().any(|byte| *byte != 0) {
            return Err(WireError::InterfaceName);
        }
        let name = std::str::from_utf8(&field[..end]).map_err(|_| WireError::InterfaceName)?;
        Self::new(name)
    }
}

/// Worker request for the capture descriptor of the published generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub generation: u64,
    pub ifname: IfName,
}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(REQUEST_LEN);
        bytes.extend_from_slice(&REQUEST_MAGIC);
        bytes.push(VERSION);
        bytes.extend_from_slice(&self.generation.to_be_bytes());
        bytes.extend_from_slice(&self.ifname.to_field());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        header(bytes, REQUEST_MAGIC, REQUEST_LEN)?;
        let generation = generation(&bytes[5..13])?;
        let ifname = IfName::from_field(&bytes[13..29])?;
        Ok(Self { generation, ifname })
    }
}

/// Worker query for one REDIRECTed UDP flow's conntrack original destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginQuery {
    pub generation: u64,
    pub peer: SocketAddrV4,
}

impl OriginQuery {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(ORIGIN_QUERY_LEN);
        bytes.extend_from_slice(&ORIGIN_QUERY_MAGIC);
        bytes.push(VERSION);
        bytes.extend_from_slice(&self.generation.to_be_bytes());
        bytes.extend_from_slice(&self.peer.ip().octets());
        bytes.extend_from_slice(&self.peer.port().to_be_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        header(bytes, ORIGIN_QUERY_MAGIC, ORIGIN_QUERY_LEN)?;
        let generation = generation(&bytes[5..13])?;
        let ip = Ipv4Addr::new(bytes[13], bytes[14], bytes[15], bytes[16]);
        let port = u16::from_be_bytes([bytes[17], bytes[18]]);
        if port == 0 || ip.is_unspecified() {
            return Err(WireError::Port);
        }
        Ok(Self {
            generation,
            peer: SocketAddrV4::new(ip, port),
        })
    }
}

/// The capture descriptor's identity and the relay excludes the owner pinned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub generation: u64,
    pub ifname: IfName,
    pub ifindex: u32,
    pub pinned: Vec<Ipv6Addr>,
}

impl Grant {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.generation == 0 {
            return Err(WireError::Generation);
        }
        if self.ifindex == 0 {
            return Err(WireError::InterfaceIndex);
        }
        if self.pinned.len() > MAX_PINNED {
            return Err(WireError::PinnedCount);
        }
        check_pins(&self.pinned)?;
        let mut bytes = Vec::with_capacity(GRANT_FIXED_LEN + 16 * self.pinned.len());
        bytes.extend_from_slice(&GRANT_MAGIC);
        bytes.push(VERSION);
        bytes.extend_from_slice(&self.generation.to_be_bytes());
        bytes.extend_from_slice(&self.ifname.to_field());
        bytes.extend_from_slice(&self.ifindex.to_be_bytes());
        bytes.push(self.pinned.len() as u8);
        for address in &self.pinned {
            bytes.extend_from_slice(&address.octets());
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < GRANT_FIXED_LEN {
            return Err(WireError::Length);
        }
        let count = bytes[GRANT_FIXED_LEN - 1] as usize;
        if count > MAX_PINNED {
            return Err(WireError::PinnedCount);
        }
        header(bytes, GRANT_MAGIC, GRANT_FIXED_LEN + 16 * count)?;
        let generation = generation(&bytes[5..13])?;
        let ifname = IfName::from_field(&bytes[13..29])?;
        let ifindex = u32::from_be_bytes([bytes[29], bytes[30], bytes[31], bytes[32]]);
        if ifindex == 0 {
            return Err(WireError::InterfaceIndex);
        }
        let pinned: Vec<Ipv6Addr> = bytes[GRANT_FIXED_LEN..]
            .chunks_exact(16)
            .map(|chunk| {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(chunk);
                Ipv6Addr::from(octets)
            })
            .collect();
        check_pins(&pinned)?;
        Ok(Self {
            generation,
            ifname,
            ifindex,
            pinned,
        })
    }
}

/// Closed refusal set; a refusal never carries a descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The request named another owner generation.
    Stale = 1,
    /// Another live worker process already holds the capture descriptor.
    Busy = 2,
    /// The peer is not the configured worker account and service cgroup.
    Identity = 3,
    /// The request was not one exact frame without descriptors.
    Malformed = 4,
    /// The owner cannot answer (no lookup hook, lookup failure).
    Unavailable = 5,
}

impl Refusal {
    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Stale),
            2 => Some(Self::Busy),
            3 => Some(Self::Identity),
            4 => Some(Self::Malformed),
            5 => Some(Self::Unavailable),
            _ => None,
        }
    }

    pub fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(REFUSAL_LEN);
        bytes.extend_from_slice(&REFUSAL_MAGIC);
        bytes.push(VERSION);
        bytes.push(self.code());
        bytes
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    Grant(Grant),
    Origin(Option<SocketAddrV4>),
    Refused(Refusal),
}

impl Reply {
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        match magic(bytes)? {
            GRANT_MAGIC => Grant::decode(bytes).map(Self::Grant),
            REFUSAL_MAGIC => {
                header(bytes, REFUSAL_MAGIC, REFUSAL_LEN)?;
                Refusal::from_code(bytes[5])
                    .map(Self::Refused)
                    .ok_or(WireError::Refusal)
            }
            ORIGIN_REPLY_MAGIC => {
                header(bytes, ORIGIN_REPLY_MAGIC, ORIGIN_REPLY_LEN)?;
                let ip = Ipv4Addr::new(bytes[6], bytes[7], bytes[8], bytes[9]);
                let port = u16::from_be_bytes([bytes[10], bytes[11]]);
                match bytes[5] {
                    0 if ip.is_unspecified() && port == 0 => Ok(Self::Origin(None)),
                    1 if !ip.is_unspecified() && port != 0 => {
                        Ok(Self::Origin(Some(SocketAddrV4::new(ip, port))))
                    }
                    _ => Err(WireError::Origin),
                }
            }
            _ => Err(WireError::Magic),
        }
    }

    pub fn encode_origin(found: Option<SocketAddrV4>) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(ORIGIN_REPLY_LEN);
        bytes.extend_from_slice(&ORIGIN_REPLY_MAGIC);
        bytes.push(VERSION);
        match found {
            Some(address) => {
                bytes.push(1);
                bytes.extend_from_slice(&address.ip().octets());
                bytes.extend_from_slice(&address.port().to_be_bytes());
            }
            None => bytes.extend_from_slice(&[0u8; 7]),
        }
        bytes
    }
}

/// A frame the worker may send to the owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Request(Request),
    Origin(OriginQuery),
}

pub fn decode_message(bytes: &[u8]) -> Result<Message, WireError> {
    match magic(bytes)? {
        REQUEST_MAGIC => Request::decode(bytes).map(Message::Request),
        ORIGIN_QUERY_MAGIC => OriginQuery::decode(bytes).map(Message::Origin),
        _ => Err(WireError::Magic),
    }
}

/// A relay exclude the owner may pin off the capture: a unique, routable,
/// non-mapped IPv6 address. The IPv4-mapped range is pinned separately.
pub fn valid_pinned(address: &Ipv6Addr) -> bool {
    let segments = address.segments();
    !(address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || segments[..5] == [0, 0, 0, 0, 0] && segments[5] == 0xffff)
}

fn check_pins(pinned: &[Ipv6Addr]) -> Result<(), WireError> {
    for (index, address) in pinned.iter().enumerate() {
        if !valid_pinned(address) || pinned[..index].contains(address) {
            return Err(WireError::PinnedAddress);
        }
    }
    Ok(())
}

fn magic(bytes: &[u8]) -> Result<[u8; 4], WireError> {
    if bytes.len() < 5 {
        return Err(WireError::Length);
    }
    Ok([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn header(bytes: &[u8], expected: [u8; 4], length: usize) -> Result<(), WireError> {
    if magic(bytes)? != expected {
        return Err(WireError::Magic);
    }
    if bytes.len() != length {
        return Err(WireError::Length);
    }
    if bytes[4] != VERSION {
        return Err(WireError::Version);
    }
    Ok(())
}

fn generation(bytes: &[u8]) -> Result<u64, WireError> {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(bytes);
    match u64::from_be_bytes(raw) {
        0 => Err(WireError::Generation),
        value => Ok(value),
    }
}
