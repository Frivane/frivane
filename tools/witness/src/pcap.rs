//! Minimal classic PCAP reader for offline witness ingestion.

use thiserror::Error;

pub const MAX_PCAP_PACKETS: usize = 65_536;
pub const MAX_PCAP_PACKET_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcapFile {
    pub link_type: u32,
    pub packets: Vec<PcapPacket>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcapPacket {
    pub index: usize,
    pub data: Vec<u8>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PcapError {
    #[error("pcap input is shorter than global header")]
    ShortGlobalHeader,
    #[error("unsupported pcap magic")]
    UnsupportedMagic,
    #[error("unsupported classic pcap version {major}.{minor}")]
    UnsupportedVersion { major: u16, minor: u16 },
    #[error("pcap packet header is truncated at offset {0}")]
    TruncatedPacketHeader(usize),
    #[error("pcap packet data is truncated at offset {offset}, caplen {caplen}")]
    TruncatedPacketData { offset: usize, caplen: usize },
    #[error("pcap input exceeds {0}-packet limit")]
    TooManyPackets(usize),
    #[error("pcap packet exceeds {0}-byte limit")]
    PacketTooLarge(usize),
    #[error("pcap snapshot length is zero")]
    ZeroSnapshotLength,
    #[error("pcap packet {index} captured length {captured} exceeds snapshot length {snaplen}")]
    CaptureExceedsSnapshot {
        index: usize,
        captured: usize,
        snaplen: usize,
    },
    #[error("pcap packet {index} capture is truncated (captured {captured}, original {original})")]
    SnapshotTruncated {
        index: usize,
        captured: usize,
        original: usize,
    },
    #[error("pcap packet {index} captured length {captured} exceeds original length {original}")]
    CaptureExceedsOriginal {
        index: usize,
        captured: usize,
        original: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, bytes: &[u8]) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes([bytes[0], bytes[1]]),
            Self::Big => u16::from_be_bytes([bytes[0], bytes[1]]),
        }
    }

    fn u32(self, bytes: &[u8]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            Self::Big => u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        }
    }
}

pub fn parse_pcap(data: &[u8]) -> Result<PcapFile, PcapError> {
    if data.len() < 24 {
        return Err(PcapError::ShortGlobalHeader);
    }

    let endian = match data.get(0..4) {
        Some([0xd4, 0xc3, 0xb2, 0xa1]) | Some([0x4d, 0x3c, 0xb2, 0xa1]) => Endian::Little,
        Some([0xa1, 0xb2, 0xc3, 0xd4]) | Some([0xa1, 0xb2, 0x3c, 0x4d]) => Endian::Big,
        _ => return Err(PcapError::UnsupportedMagic),
    };

    let version_major = endian.u16(&data[4..6]);
    let version_minor = endian.u16(&data[6..8]);
    if (version_major, version_minor) != (2, 4) {
        return Err(PcapError::UnsupportedVersion {
            major: version_major,
            minor: version_minor,
        });
    }
    let snaplen = endian.u32(&data[16..20]) as usize;
    if snaplen == 0 {
        return Err(PcapError::ZeroSnapshotLength);
    }
    let link_type = endian.u32(&data[20..24]);
    let mut packets = Vec::new();
    let mut offset = 24usize;
    let mut index = 0usize;

    while offset < data.len() {
        if index >= MAX_PCAP_PACKETS {
            return Err(PcapError::TooManyPackets(MAX_PCAP_PACKETS));
        }
        if offset + 16 > data.len() {
            return Err(PcapError::TruncatedPacketHeader(offset));
        }
        let caplen = endian.u32(&data[offset + 8..offset + 12]) as usize;
        let original = endian.u32(&data[offset + 12..offset + 16]) as usize;
        offset += 16;
        if caplen > MAX_PCAP_PACKET_BYTES {
            return Err(PcapError::PacketTooLarge(MAX_PCAP_PACKET_BYTES));
        }
        if caplen > snaplen {
            return Err(PcapError::CaptureExceedsSnapshot {
                index,
                captured: caplen,
                snaplen,
            });
        }
        if caplen < original {
            return Err(PcapError::SnapshotTruncated {
                index,
                captured: caplen,
                original,
            });
        }
        if caplen > original {
            return Err(PcapError::CaptureExceedsOriginal {
                index,
                captured: caplen,
                original,
            });
        }
        let Some(end) = offset.checked_add(caplen) else {
            return Err(PcapError::TruncatedPacketData { offset, caplen });
        };
        if end > data.len() {
            return Err(PcapError::TruncatedPacketData { offset, caplen });
        }
        packets.push(PcapPacket {
            index,
            data: data[offset..end].to_vec(),
        });
        index += 1;
        offset = end;
    }

    Ok(PcapFile { link_type, packets })
}
