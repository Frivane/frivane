//! Input plumbing for witness classification.

use std::{collections::HashMap, fs, io::Read, path::PathBuf};

use thiserror::Error;

use crate::{
    pcap::parse_pcap,
    tcp::{extract_tcp_ipv4_payload_checked, validate_pcap_link_type, TcpPayloadError},
};

pub const MAX_PCAP_INPUT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TCP_FLOW_BYTES: usize = 1024 * 1024;

struct TcpFlow {
    address_label: String,
    next_sequence: u32,
    bytes: Vec<u8>,
    segments: Vec<(usize, usize)>,
    terminated: bool,
}

#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("exactly one input source must be selected")]
    InvalidSourceSelection,
    #[error("interface capture is not implemented in this slice: {0}")]
    InterfaceUnsupported(String),
    #[error("failed to decode hex input: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("failed to read input: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse pcap input: {0}")]
    Pcap(#[from] crate::pcap::PcapError),
    #[error("failed to decode PCAP packet: {0}")]
    PcapDecode(#[from] TcpPayloadError),
    #[error("PCAP input contains no packets")]
    EmptyPcap,
    #[error("PCAP input contains no supported nonempty TCP payloads")]
    NoTcpPayload,
    #[error("PCAP input exceeds {0}-byte limit")]
    PcapInputTooLarge(u64),
    #[error("TCP stream sequence is not contiguous at packet {packet}")]
    TcpSequenceNotContiguous { packet: usize },
    #[error("TCP session boundary is unsupported at packet {packet}")]
    TcpSessionBoundaryUnsupported { packet: usize },
    #[error("TCP stream exceeds {0}-byte limit")]
    TcpStreamTooLarge(usize),
    #[error("PCAP packet {packet} requires unsupported TLS framing: {reason}")]
    TlsFramingUnsupported { packet: usize, reason: &'static str },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputSource {
    Hex(String),
    File(PathBuf),
    PcapFile(PathBuf),
    Stdin,
    Interface(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedRecord {
    pub label_suffix: Option<String>,
    pub bytes: Vec<u8>,
}

impl InputSource {
    pub fn read_records(self) -> Result<Vec<CapturedRecord>, CaptureError> {
        match self {
            Self::Hex(hex) => Ok(vec![CapturedRecord {
                label_suffix: None,
                bytes: hex::decode(hex.trim())?,
            }]),
            Self::File(path) => Ok(vec![CapturedRecord {
                label_suffix: None,
                bytes: fs::read(path)?,
            }]),
            Self::PcapFile(path) => {
                // `take` bounds the read even if the file grows after open.
                let mut data = Vec::new();
                fs::File::open(path)?
                    .take(MAX_PCAP_INPUT_BYTES + 1)
                    .read_to_end(&mut data)?;
                if data.len() as u64 > MAX_PCAP_INPUT_BYTES {
                    return Err(CaptureError::PcapInputTooLarge(MAX_PCAP_INPUT_BYTES));
                }
                let pcap = parse_pcap(&data)?;
                validate_pcap_link_type(pcap.link_type)?;
                if pcap.packets.is_empty() {
                    return Err(CaptureError::EmptyPcap);
                }
                let mut payload_flows: HashMap<_, TcpFlow> = HashMap::new();
                let mut records = Vec::new();
                for packet in pcap.packets {
                    if let Some(tcp) =
                        extract_tcp_ipv4_payload_checked(pcap.link_type, &packet.data)?
                    {
                        let flow = (tcp.src_addr, tcp.src_port, tcp.dst_addr, tcp.dst_port);
                        if tcp.payload.is_empty() {
                            if tcp.flags & 0x07 != 0 {
                                if let Some(stream) = payload_flows.get_mut(&flow) {
                                    stream.terminated = true;
                                }
                            }
                            continue;
                        }
                        use std::collections::hash_map::Entry;
                        match payload_flows.entry(flow) {
                            Entry::Vacant(entry) => {
                                if tcp.payload.len() > MAX_TCP_FLOW_BYTES {
                                    return Err(CaptureError::TcpStreamTooLarge(
                                        MAX_TCP_FLOW_BYTES,
                                    ));
                                }
                                entry.insert(TcpFlow {
                                    address_label: format!(
                                        "{}:{}->{}:{}",
                                        tcp.src_addr, tcp.src_port, tcp.dst_addr, tcp.dst_port
                                    ),
                                    next_sequence: tcp
                                        .sequence
                                        .wrapping_add(tcp.payload.len() as u32)
                                        .wrapping_add(u32::from(tcp.flags & 0x02 != 0)),
                                    bytes: tcp.payload,
                                    segments: vec![(0, packet.index)],
                                    terminated: tcp.flags & 0x05 != 0,
                                });
                            }
                            Entry::Occupied(mut entry) => {
                                let stream = entry.get_mut();
                                if stream.terminated || tcp.flags & 0x02 != 0 {
                                    return Err(CaptureError::TcpSessionBoundaryUnsupported {
                                        packet: packet.index,
                                    });
                                }
                                if tcp.sequence != stream.next_sequence {
                                    return Err(CaptureError::TcpSequenceNotContiguous {
                                        packet: packet.index,
                                    });
                                }
                                if tcp.payload.len() > MAX_TCP_FLOW_BYTES - stream.bytes.len() {
                                    return Err(CaptureError::TcpStreamTooLarge(
                                        MAX_TCP_FLOW_BYTES,
                                    ));
                                }
                                stream.next_sequence =
                                    stream.next_sequence.wrapping_add(tcp.payload.len() as u32);
                                stream.segments.push((stream.bytes.len(), packet.index));
                                stream.bytes.extend_from_slice(&tcp.payload);
                                stream.terminated = tcp.flags & 0x05 != 0;
                            }
                        }
                    }
                }
                if payload_flows.is_empty() {
                    return Err(CaptureError::NoTcpPayload);
                }
                // Validate the entire input before exposing any classification.
                // Contiguous segments are assembled by sequence; incomplete,
                // overlapping and unsupported framing refuses the whole file.
                for stream in payload_flows.into_values() {
                    let mut offset = 0;
                    let mut ordinal = 0;
                    let mut segment_index = 0;
                    while offset < stream.bytes.len() {
                        while segment_index + 1 < stream.segments.len()
                            && stream.segments[segment_index + 1].0 <= offset
                        {
                            segment_index += 1;
                        }
                        let record_packet = stream.segments[segment_index].1;
                        let remaining = &stream.bytes[offset..];
                        if remaining.len() < 5 {
                            return Err(CaptureError::TlsFramingUnsupported {
                                packet: record_packet,
                                reason: "split, truncated, or coalesced TLS records",
                            });
                        }
                        if !(20..=24).contains(&remaining[0]) || remaining[1] != 3 {
                            return Err(CaptureError::TlsFramingUnsupported {
                                packet: record_packet,
                                reason: "payload is not a complete supported TLS record",
                            });
                        }
                        let length = usize::from(u16::from_be_bytes([remaining[3], remaining[4]]));
                        let end = 5 + length;
                        if end > remaining.len() {
                            return Err(CaptureError::TlsFramingUnsupported {
                                packet: record_packet,
                                reason: "split, truncated, or coalesced TLS records",
                            });
                        }
                        let bytes = &remaining[..end];
                        validate_single_tls_record(bytes).map_err(|reason| {
                            CaptureError::TlsFramingUnsupported {
                                packet: record_packet,
                                reason,
                            }
                        })?;
                        records.push((
                            record_packet,
                            ordinal,
                            CapturedRecord {
                                label_suffix: Some(format!(
                                    "packet={} {}",
                                    record_packet, stream.address_label
                                )),
                                bytes: bytes.to_vec(),
                            },
                        ));
                        ordinal += 1;
                        offset += end;
                    }
                }
                records.sort_by_key(|(packet, ordinal, _)| (*packet, *ordinal));
                Ok(records.into_iter().map(|(_, _, record)| record).collect())
            }
            Self::Stdin => {
                let mut data = Vec::new();
                std::io::stdin().read_to_end(&mut data)?;
                Ok(vec![CapturedRecord {
                    label_suffix: None,
                    bytes: data,
                }])
            }
            Self::Interface(name) => Err(CaptureError::InterfaceUnsupported(name)),
        }
    }
}

pub fn select_source(
    input_hex: Option<String>,
    input_file: Option<PathBuf>,
    input_pcap: Option<PathBuf>,
    stdin: bool,
    interface: Option<String>,
) -> Result<InputSource, CaptureError> {
    let selected = usize::from(input_hex.is_some())
        + usize::from(input_file.is_some())
        + usize::from(input_pcap.is_some())
        + usize::from(stdin)
        + usize::from(interface.is_some());
    if selected != 1 {
        return Err(CaptureError::InvalidSourceSelection);
    }

    if let Some(hex) = input_hex {
        return Ok(InputSource::Hex(hex));
    }
    if let Some(path) = input_file {
        return Ok(InputSource::File(path));
    }
    if let Some(path) = input_pcap {
        return Ok(InputSource::PcapFile(path));
    }
    if stdin {
        return Ok(InputSource::Stdin);
    }
    Ok(InputSource::Interface(
        interface.expect("selected interface"),
    ))
}

/// Require a complete TLS record and a complete handshake message. Raw
/// file/hex/stdin inputs retain the general classifier API.
fn validate_single_tls_record(payload: &[u8]) -> Result<(), &'static str> {
    if payload.len() < 5 || !(20..=24).contains(&payload[0]) || payload[1] != 3 {
        return Err("payload is not a complete supported TLS record");
    }
    let record_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
    if record_len != payload.len() - 5 {
        return Err("split, truncated, or coalesced TLS records");
    }
    if payload[0] == 22 {
        let handshake = &payload[5..];
        if handshake.len() < 4 {
            return Err("short TLS handshake header");
        }
        let handshake_len = (usize::from(handshake[1]) << 16)
            | (usize::from(handshake[2]) << 8)
            | usize::from(handshake[3]);
        if handshake_len != handshake.len() - 4 {
            return Err("split or coalesced TLS handshake messages");
        }
    }
    Ok(())
}
