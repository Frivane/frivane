//! Version-bound cryptographic parameters. Unknown wire versions are refused.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Version {
    #[default]
    V1,
    V2,
}
impl TryFrom<u32> for Version {
    type Error = quinn_proto::ConnectError;
    fn try_from(wire: u32) -> Result<Self, Self::Error> {
        match wire {
            1 => Ok(Self::V1),
            quinn_proto::version::V2 => Ok(Self::V2),
            _ => Err(quinn_proto::ConnectError::UnsupportedVersion),
        }
    }
}
impl Version {
    pub fn labels(self) -> [&'static [u8]; 4] {
        match self {
            Self::V1 => [b"quic key", b"quic iv", b"quic hp", b"quic ku"],
            Self::V2 => [b"quicv2 key", b"quicv2 iv", b"quicv2 hp", b"quicv2 ku"],
        }
    }
    pub fn salt(self) -> &'static [u8; 20] {
        match self {
            Self::V1 => &super::initial::INITIAL_SALT_V1,
            Self::V2 => &[
                0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
                0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
            ],
        }
    }
}
