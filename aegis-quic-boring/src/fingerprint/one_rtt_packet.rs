//! Bounded, authenticated offline decryption of a selected QUIC v1 1-RTT
//! short-header packet. This does not itself classify HTTP/3 streams.

use crate::crypto::suite::Suite;
use crate::Error;
use bytes::BytesMut;
use quinn_proto::crypto::{HeaderKey, PacketKey};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use zeroize::Zeroizing;

const MAX_PACKET_BYTES: usize = 65_535;
const MAX_PACKET_NUMBER: u64 = (1 << 62) - 1;

/// An NSS keylog entry is accepted only for the ClientHello random from the
/// selected Initial flow. Secret bytes are zeroed when this object is dropped.
pub struct SelectedTrafficSecrets {
    pub client: Zeroizing<Vec<u8>>,
    pub server: Zeroizing<Vec<u8>>,
}

pub fn client_hello_random(handshake: &[u8]) -> Result<[u8; 32], Error> {
    if handshake.len() < 38 || handshake[0] != 1 {
        return Err(Error::Crypto("selected ClientHello random unavailable"));
    }
    let body_len = (usize::from(handshake[1]) << 16)
        | (usize::from(handshake[2]) << 8)
        | usize::from(handshake[3]);
    if body_len + 4 != handshake.len() || handshake[4..6] != [3, 3] {
        return Err(Error::Crypto("selected ClientHello shape refused"));
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&handshake[6..38]);
    Ok(random)
}

pub fn selected_keylog_secrets(
    keylog: &[u8],
    client_random: &[u8; 32],
    suite: Suite,
) -> Result<SelectedTrafficSecrets, Error> {
    if keylog.is_empty() || keylog.len() > 64 * 1024 {
        return Err(Error::Crypto("H3 keylog size refused"));
    }
    let text = std::str::from_utf8(keylog).map_err(|_| Error::Crypto("H3 keylog UTF-8 refused"))?;
    let wanted = hex::encode(client_random);
    let secret_len = if suite == Suite::Aes256Gcm { 48 } else { 32 };
    let mut client = None;
    let mut server = None;
    for line in text.lines().take(65) {
        let mut fields = line.split_ascii_whitespace();
        let label = fields
            .next()
            .ok_or(Error::Crypto("H3 keylog blank line refused"))?;
        let random = fields
            .next()
            .ok_or(Error::Crypto("H3 keylog random missing"))?;
        let secret = fields
            .next()
            .ok_or(Error::Crypto("H3 keylog secret missing"))?;
        if fields.next().is_some() {
            return Err(Error::Crypto("H3 keylog extra fields refused"));
        }
        if random != wanted {
            continue;
        }
        let target = match label {
            "CLIENT_TRAFFIC_SECRET_0" => &mut client,
            "SERVER_TRAFFIC_SECRET_0" => &mut server,
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET" | "SERVER_HANDSHAKE_TRAFFIC_SECRET" => continue,
            _ => return Err(Error::Crypto("selected H3 keylog label refused")),
        };
        if target.is_some() {
            return Err(Error::Crypto("duplicate selected H3 traffic secret"));
        }
        let decoded = Zeroizing::new(
            hex::decode(secret).map_err(|_| Error::Crypto("H3 keylog secret hex refused"))?,
        );
        if decoded.len() != secret_len {
            return Err(Error::Crypto("H3 keylog secret length refused"));
        }
        *target = Some(decoded);
    }
    if text.lines().count() > 65 {
        return Err(Error::Crypto("H3 keylog entry count exceeded"));
    }
    Ok(SelectedTrafficSecrets {
        client: client.ok_or(Error::Crypto("selected H3 client traffic secret missing"))?,
        server: server.ok_or(Error::Crypto("selected H3 server traffic secret missing"))?,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct OneRttPacket {
    pub packet_number: u64,
    pub plaintext: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketDirection {
    ClientToServer,
    ServerToClient,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectedUdpTuple {
    pub client: SocketAddr,
    pub server: SocketAddr,
}

struct DirectionHistory {
    destination_cid: Vec<u8>,
    largest: Option<u64>,
    seen: BTreeSet<u64>,
}

/// The CIDs here must be learned from the *opposite endpoint's* selected
/// Initial source CID. The client's original destination CID is not a valid
/// substitute for the server-issued CID after the handshake.
pub struct SelectedOneRttFlow {
    tuple: SelectedUdpTuple,
    client: DirectionHistory,
    server: DirectionHistory,
}

impl SelectedOneRttFlow {
    pub fn from_authenticated_initials(
        client: &super::initial_packet::InitialPacket,
        server: &super::initial_packet::InitialPacket,
        tuple: SelectedUdpTuple,
    ) -> Result<Self, Error> {
        if client.version != 1
            || server.version != 1
            || server.dcid != client.scid
            || client.initial_secret_dcid != client.dcid
            || server.initial_secret_dcid != client.dcid
        {
            return Err(Error::Crypto(
                "selected Initial pair does not bind one flow",
            ));
        }
        Self::new(&server.scid, &client.scid, tuple)
    }

    fn new(
        server_issued_cid: &[u8],
        client_issued_cid: &[u8],
        tuple: SelectedUdpTuple,
    ) -> Result<Self, Error> {
        if server_issued_cid.is_empty()
            || server_issued_cid.len() > 20
            || client_issued_cid.len() > 20
            || tuple.client.port() == 0
            || tuple.server.port() == 0
            || tuple.client == tuple.server
        {
            return Err(Error::Crypto(
                "selected Initial CID or UDP tuple unavailable",
            ));
        }
        Ok(Self {
            tuple,
            client: DirectionHistory {
                destination_cid: server_issued_cid.to_vec(),
                largest: None,
                seen: BTreeSet::new(),
            },
            server: DirectionHistory {
                destination_cid: client_issued_cid.to_vec(),
                largest: None,
                seen: BTreeSet::new(),
            },
        })
    }

    pub fn decode(
        &mut self,
        direction: PacketDirection,
        source: SocketAddr,
        destination: SocketAddr,
        datagram: &[u8],
        suite: Suite,
        traffic_secret: &[u8],
    ) -> Result<OneRttPacket, Error> {
        let expected = match direction {
            PacketDirection::ClientToServer => (self.tuple.client, self.tuple.server),
            PacketDirection::ServerToClient => (self.tuple.server, self.tuple.client),
        };
        if (source, destination) != expected {
            return Err(Error::Crypto("selected 1-RTT UDP four-tuple mismatch"));
        }
        let history = match direction {
            PacketDirection::ClientToServer => &mut self.client,
            PacketDirection::ServerToClient => &mut self.server,
        };
        if history.seen.len() >= 4096 {
            return Err(Error::Crypto("selected 1-RTT packet count exceeded"));
        }
        let packet = decode_one_rtt(
            datagram,
            &history.destination_cid,
            suite,
            traffic_secret,
            history.largest,
        )?;
        if !history.seen.insert(packet.packet_number) {
            return Err(Error::Crypto("duplicate selected 1-RTT packet number"));
        }
        history.largest = Some(history.largest.map_or(packet.packet_number, |largest| {
            largest.max(packet.packet_number)
        }));
        Ok(packet)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct StreamFragment {
    pub stream_id: u64,
    pub offset: u64,
    pub fin: bool,
    pub data: Vec<u8>,
}

#[derive(Default)]
struct StreamState {
    data: Vec<u8>,
    filled: Vec<bool>,
    final_size: Option<usize>,
}

#[derive(Default)]
pub struct StreamReassembly {
    streams: BTreeMap<u64, StreamState>,
    allocated: usize,
}

impl StreamReassembly {
    pub fn push(&mut self, fragment: &StreamFragment) -> Result<(), Error> {
        let offset = usize::try_from(fragment.offset)
            .map_err(|_| Error::Crypto("1-RTT STREAM offset oversized"))?;
        let end = offset
            .checked_add(fragment.data.len())
            .filter(|end| *end <= 1 << 20)
            .ok_or(Error::Crypto("1-RTT STREAM reassembly bound exceeded"))?;
        if !self.streams.contains_key(&fragment.stream_id) && self.streams.len() >= 64 {
            return Err(Error::Crypto("1-RTT stream count exceeded"));
        }
        let state = self.streams.entry(fragment.stream_id).or_default();
        if state.final_size.is_some_and(|final_size| end > final_size) {
            return Err(Error::Crypto("1-RTT STREAM past FIN"));
        }
        if fragment.fin {
            if state.final_size.is_some_and(|final_size| final_size != end) {
                return Err(Error::Crypto("1-RTT conflicting FIN"));
            }
            if state
                .filled
                .get(end..)
                .is_some_and(|tail| tail.iter().any(|filled| *filled))
            {
                return Err(Error::Crypto("1-RTT FIN before buffered STREAM bytes"));
            }
            state.final_size = Some(end);
        }
        if end > state.data.len() {
            let growth = end - state.data.len();
            self.allocated = self
                .allocated
                .checked_add(growth)
                .filter(|total| *total <= 2 << 20)
                .ok_or(Error::Crypto("1-RTT total reassembly bound exceeded"))?;
            state.data.resize(end, 0);
            state.filled.resize(end, false);
        }
        for (index, byte) in fragment.data.iter().enumerate() {
            let at = offset + index;
            if state.filled[at] && state.data[at] != *byte {
                return Err(Error::Crypto("1-RTT overlapping STREAM bytes differ"));
            }
            state.data[at] = *byte;
            state.filled[at] = true;
        }
        Ok(())
    }

    /// Contiguous authenticated bytes from stream offset zero. Control and
    /// QPACK streams normally stay open, so they need not carry FIN.
    pub fn prefix(&self, stream_id: u64) -> Option<&[u8]> {
        let state = self.streams.get(&stream_id)?;
        let prefix = state.filled.iter().take_while(|filled| **filled).count();
        Some(&state.data[..prefix])
    }

    /// A request/response stream must end with FIN and have no byte gaps.
    pub fn complete(&self, stream_id: u64) -> Option<&[u8]> {
        let state = self.streams.get(&stream_id)?;
        let final_size = state.final_size?;
        if state.filled.get(..final_size)?.iter().all(|filled| *filled) {
            Some(&state.data[..final_size])
        } else {
            None
        }
    }

    pub fn ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.streams.keys().copied()
    }
}

pub fn decode_one_rtt(
    datagram: &[u8],
    dcid: &[u8],
    suite: Suite,
    traffic_secret: &[u8],
    largest_packet_number: Option<u64>,
) -> Result<OneRttPacket, Error> {
    if dcid.len() > 20 || datagram.len() > MAX_PACKET_BYTES {
        return Err(Error::Crypto("1-RTT CID or packet length refused"));
    }
    let secret_len = if suite == Suite::Aes256Gcm { 48 } else { 32 };
    if traffic_secret.len() != secret_len {
        return Err(Error::Crypto("1-RTT traffic-secret length refused"));
    }
    if largest_packet_number.is_some_and(|number| number >= MAX_PACKET_NUMBER) {
        return Err(Error::Crypto("1-RTT packet-number history refused"));
    }
    let pn_offset = 1 + dcid.len();
    let sample_end = pn_offset + 4 + 16;
    if datagram.len() < sample_end
        || datagram[0] & 0xc0 != 0x40
        || datagram.get(1..pn_offset) != Some(dcid)
    {
        return Err(Error::Crypto("1-RTT short header or selected CID refused"));
    }

    // The selected CID determines the short-header packet-number offset.
    // Header protection is undone before the packet-number length is read;
    // the AEAD then authenticates the complete unmasked header and payload.
    let (packet_key, header_key) = crate::crypto::keys::keys_from_secret(suite, traffic_secret);
    let mut packet = datagram.to_vec();
    header_key.decrypt(pn_offset, &mut packet);
    if packet[0] & 0x18 != 0 || packet[0] & 0x04 != 0 {
        return Err(Error::Crypto("1-RTT reserved bits or key phase refused"));
    }
    let pn_len = usize::from((packet[0] & 0x03) + 1);
    let truncated = packet[pn_offset..pn_offset + pn_len]
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    let packet_number = expand_packet_number(truncated, pn_len, largest_packet_number)?;
    let header_len = pn_offset + pn_len;
    let mut payload = BytesMut::from(&packet[header_len..]);
    packet_key
        .decrypt(packet_number, &packet[..header_len], &mut payload)
        .map_err(|_| Error::Crypto("1-RTT AEAD tag refused"))?;
    Ok(OneRttPacket {
        packet_number,
        plaintext: payload.to_vec(),
    })
}

fn expand_packet_number(truncated: u64, pn_len: usize, largest: Option<u64>) -> Result<u64, Error> {
    let window = 1u64 << (pn_len * 8);
    let half = window / 2;
    let expected = largest.map_or(0, |number| number + 1);
    let candidate = (expected & !(window - 1)) | truncated;
    let number = if candidate + half <= expected && candidate <= MAX_PACKET_NUMBER - window {
        candidate + window
    } else if candidate > expected.saturating_add(half) && candidate >= window {
        candidate - window
    } else {
        candidate
    };
    if number > MAX_PACKET_NUMBER {
        return Err(Error::Crypto("1-RTT packet number exceeds QUIC limit"));
    }
    Ok(number)
}

fn read_varint(input: &[u8], cursor: &mut usize) -> Result<u64, Error> {
    let first = *input
        .get(*cursor)
        .ok_or(Error::Crypto("1-RTT frame varint truncated"))?;
    let length = 1usize << (first >> 6);
    let end = cursor
        .checked_add(length)
        .filter(|end| *end <= input.len())
        .ok_or(Error::Crypto("1-RTT frame varint truncated"))?;
    let mut value = u64::from(first & 0x3f);
    for byte in &input[*cursor + 1..end] {
        value = (value << 8) | u64::from(*byte);
    }
    *cursor = end;
    Ok(value)
}

fn skip_bytes(input: &[u8], cursor: &mut usize, length: u64) -> Result<(), Error> {
    let length = usize::try_from(length).map_err(|_| Error::Crypto("1-RTT frame oversized"))?;
    *cursor = cursor
        .checked_add(length)
        .filter(|end| *end <= input.len())
        .ok_or(Error::Crypto("1-RTT frame truncated"))?;
    Ok(())
}

/// QUIC permits a short-header packet only as the last packet in a UDP
/// datagram. Peel preceding v1 long-header packets by their explicit lengths;
/// the returned final span still requires 1-RTT AEAD authentication. GSO
/// superpackets containing multiple short packets have no parseable boundary
/// and therefore fail AEAD rather than being guessed apart.
pub fn final_short_packet(datagram: &[u8]) -> Result<Option<&[u8]>, Error> {
    if datagram.is_empty() || datagram.len() > MAX_PACKET_BYTES {
        return Err(Error::Crypto("QUIC datagram length refused"));
    }
    let mut cursor = 0usize;
    let mut long_packets = 0usize;
    while datagram[cursor] & 0x80 != 0 {
        long_packets += 1;
        if long_packets > 8 || datagram[cursor] & 0x40 == 0 {
            return Err(Error::Crypto("QUIC long-header count or fixed bit refused"));
        }
        let packet_start = cursor;
        cursor += 1;
        let version_end = cursor
            .checked_add(4)
            .filter(|end| *end <= datagram.len())
            .ok_or(Error::Crypto("QUIC long-header version truncated"))?;
        if datagram[cursor..version_end] != [0, 0, 0, 1] {
            return Err(Error::Crypto("QUIC long-header version refused"));
        }
        cursor = version_end;
        let dcid_len = usize::from(
            *datagram
                .get(cursor)
                .ok_or(Error::Crypto("QUIC DCID missing"))?,
        );
        cursor += 1;
        if dcid_len > 20 {
            return Err(Error::Crypto("QUIC long-header DCID oversized"));
        }
        skip_bytes(datagram, &mut cursor, dcid_len as u64)?;
        let scid_len = usize::from(
            *datagram
                .get(cursor)
                .ok_or(Error::Crypto("QUIC SCID missing"))?,
        );
        cursor += 1;
        if scid_len > 20 {
            return Err(Error::Crypto("QUIC long-header SCID oversized"));
        }
        skip_bytes(datagram, &mut cursor, scid_len as u64)?;
        match datagram[packet_start] & 0x30 {
            0x00 => {
                let token_len = read_varint(datagram, &mut cursor)?;
                skip_bytes(datagram, &mut cursor, token_len)?;
            }
            0x10 | 0x20 => {}
            _ => return Err(Error::Crypto("QUIC Retry cannot be split as length packet")),
        }
        let length = read_varint(datagram, &mut cursor)?;
        if length < 17 {
            return Err(Error::Crypto(
                "QUIC long-header protected payload too short",
            ));
        }
        skip_bytes(datagram, &mut cursor, length)?;
        if cursor == datagram.len() {
            return Ok(None);
        }
    }
    Ok(Some(&datagram[cursor..]))
}

/// Extract only authenticated STREAM fragments. Every other recognized QUIC
/// frame is skipped with its exact grammar; unknown extensions fail closed.
pub fn stream_fragments(plaintext: &[u8]) -> Result<Vec<StreamFragment>, Error> {
    let mut cursor = 0usize;
    let mut frames = 0usize;
    let mut streams = Vec::new();
    while cursor < plaintext.len() {
        frames += 1;
        if frames > 256 {
            return Err(Error::Crypto("1-RTT frame count exceeded"));
        }
        let kind = read_varint(plaintext, &mut cursor)?;
        match kind {
            0x00 | 0x01 | 0x1e => {} // PADDING, PING, HANDSHAKE_DONE
            0x02 | 0x03 => {
                for _ in 0..2 {
                    read_varint(plaintext, &mut cursor)?;
                }
                let range_count = read_varint(plaintext, &mut cursor)?;
                if range_count > 256 {
                    return Err(Error::Crypto("1-RTT ACK ranges exceeded"));
                }
                read_varint(plaintext, &mut cursor)?;
                for _ in 0..range_count {
                    read_varint(plaintext, &mut cursor)?;
                    read_varint(plaintext, &mut cursor)?;
                }
                if kind == 0x03 {
                    for _ in 0..3 {
                        read_varint(plaintext, &mut cursor)?;
                    }
                }
            }
            0x04 => {
                for _ in 0..3 {
                    read_varint(plaintext, &mut cursor)?;
                }
            }
            0x05 | 0x11 | 0x15 => {
                for _ in 0..2 {
                    read_varint(plaintext, &mut cursor)?;
                }
            }
            0x06 => {
                read_varint(plaintext, &mut cursor)?; // CRYPTO offset
                let length = read_varint(plaintext, &mut cursor)?;
                skip_bytes(plaintext, &mut cursor, length)?;
            }
            0x07 => {
                let length = read_varint(plaintext, &mut cursor)?;
                skip_bytes(plaintext, &mut cursor, length)?;
            }
            0x08..=0x0f => {
                let stream_id = read_varint(plaintext, &mut cursor)?;
                let offset = if kind & 0x04 != 0 {
                    read_varint(plaintext, &mut cursor)?
                } else {
                    0
                };
                let length = if kind & 0x02 != 0 {
                    usize::try_from(read_varint(plaintext, &mut cursor)?)
                        .map_err(|_| Error::Crypto("1-RTT STREAM oversized"))?
                } else {
                    plaintext.len() - cursor
                };
                let end = cursor
                    .checked_add(length)
                    .filter(|end| *end <= plaintext.len())
                    .ok_or(Error::Crypto("1-RTT STREAM truncated"))?;
                if streams.len() >= 64 || offset > (1 << 20) || length > (1 << 20) {
                    return Err(Error::Crypto("1-RTT STREAM bound exceeded"));
                }
                streams.push(StreamFragment {
                    stream_id,
                    offset,
                    fin: kind & 0x01 != 0,
                    data: plaintext[cursor..end].to_vec(),
                });
                cursor = end;
            }
            0x10 | 0x12..=0x14 | 0x16..=0x17 => {
                read_varint(plaintext, &mut cursor)?;
            }
            0x18 | 0x19 => return Err(Error::Crypto("1-RTT CID rotation not qualified")),
            0x1a | 0x1b => skip_bytes(plaintext, &mut cursor, 8)?,
            0x1c | 0x1d => {
                read_varint(plaintext, &mut cursor)?; // error code
                if kind == 0x1c {
                    read_varint(plaintext, &mut cursor)?; // frame type
                }
                let length = read_varint(plaintext, &mut cursor)?;
                skip_bytes(plaintext, &mut cursor, length)?;
            }
            0x30 => cursor = plaintext.len(), // DATAGRAM without length
            0x31 => {
                let length = read_varint(plaintext, &mut cursor)?;
                skip_bytes(plaintext, &mut cursor, length)?;
            }
            _ => return Err(Error::Crypto("unsupported 1-RTT frame")),
        }
    }
    Ok(streams)
}

#[derive(Debug, PartialEq, Eq)]
pub struct H3Message {
    /// Raw QPACK field block; interpreting POST/status requires a separate
    /// bounded QPACK decoder. These bytes are still AEAD-authenticated.
    pub headers: Vec<u8>,
    pub body: Vec<u8>,
}

/// Parse a FIN-complete H3 request/response stream. Strict frame grammar
/// prevents an unauthenticated terminator log from substituting for stream
/// completion or body length, but does not yet interpret QPACK fields.
pub fn h3_message(complete_stream: &[u8]) -> Result<H3Message, Error> {
    let mut cursor = 0usize;
    let mut frames = 0usize;
    let mut headers = None;
    let mut body = Vec::new();
    while cursor < complete_stream.len() {
        frames += 1;
        if frames > 256 {
            return Err(Error::Crypto("H3 request frame count exceeded"));
        }
        let kind = read_varint(complete_stream, &mut cursor)?;
        let length = usize::try_from(read_varint(complete_stream, &mut cursor)?)
            .map_err(|_| Error::Crypto("H3 frame oversized"))?;
        let end = cursor
            .checked_add(length)
            .filter(|end| *end <= complete_stream.len())
            .ok_or(Error::Crypto("H3 frame truncated"))?;
        match kind {
            0x01 if headers.is_none() && body.is_empty() && length <= 64 * 1024 => {
                headers = Some(complete_stream[cursor..end].to_vec());
            }
            0x00 if headers.is_some() => {
                if body.len().saturating_add(length) > 1 << 20 {
                    return Err(Error::Crypto("H3 body bound exceeded"));
                }
                body.extend_from_slice(&complete_stream[cursor..end]);
            }
            _ => return Err(Error::Crypto("H3 request frame order or type refused")),
        }
        cursor = end;
    }
    let headers = headers.ok_or(Error::Crypto("H3 HEADERS missing"))?;
    Ok(H3Message { headers, body })
}

/// The first client control-stream frame must be SETTINGS, with no duplicate
/// identifiers or RFC-reserved HTTP/2 setting codes. The QPACK unidirectional
/// streams are independently identified by their stream-type varint.
pub fn h3_client_settings(control_prefix: &[u8]) -> Result<&[u8], Error> {
    let mut cursor = 0usize;
    if read_varint(control_prefix, &mut cursor)? != 0x00
        || read_varint(control_prefix, &mut cursor)? != 0x04
    {
        return Err(Error::Crypto("H3 client control/SETTINGS missing"));
    }
    let length = usize::try_from(read_varint(control_prefix, &mut cursor)?)
        .map_err(|_| Error::Crypto("H3 SETTINGS oversized"))?;
    let end = cursor
        .checked_add(length)
        .filter(|end| *end <= control_prefix.len() && length <= 4096)
        .ok_or(Error::Crypto("H3 SETTINGS truncated or oversized"))?;
    let mut setting_cursor = cursor;
    let mut seen = BTreeSet::new();
    while setting_cursor < end {
        let id = read_varint(control_prefix, &mut setting_cursor)?;
        let _value = read_varint(control_prefix, &mut setting_cursor)?;
        if setting_cursor > end || !seen.insert(id) || matches!(id, 0x02..=0x05) {
            return Err(Error::Crypto("H3 SETTINGS identifier refused"));
        }
    }
    Ok(&control_prefix[cursor..end])
}

pub fn h3_qpack_stream(stream_prefix: &[u8], expected_type: u64) -> Result<&[u8], Error> {
    if !matches!(expected_type, 0x02 | 0x03) {
        return Err(Error::Crypto("H3 QPACK stream type refused"));
    }
    let mut cursor = 0usize;
    if read_varint(stream_prefix, &mut cursor)? != expected_type {
        return Err(Error::Crypto("H3 QPACK stream type mismatch"));
    }
    if stream_prefix.len() - cursor > 64 * 1024 {
        return Err(Error::Crypto("H3 QPACK stream oversized"));
    }
    Ok(&stream_prefix[cursor..])
}

#[derive(Debug, PartialEq, Eq)]
pub struct AuthenticatedH3FrameWitness {
    request_stream_id: u64,
    client_settings: Vec<u8>,
    client_qpack_encoder: Vec<u8>,
    client_qpack_decoder: Vec<u8>,
    request: H3Message,
    response: H3Message,
}

impl AuthenticatedH3FrameWitness {
    pub fn request_stream_id(&self) -> u64 {
        self.request_stream_id
    }
    pub fn client_settings(&self) -> &[u8] {
        &self.client_settings
    }
    pub fn client_qpack_encoder(&self) -> &[u8] {
        &self.client_qpack_encoder
    }
    pub fn client_qpack_decoder(&self) -> &[u8] {
        &self.client_qpack_decoder
    }
    pub fn request(&self) -> &H3Message {
        &self.request
    }
    pub fn response(&self) -> &H3Message {
        &self.response
    }

    pub fn verify_selected_post(&self, path: &str) -> Result<(), Error> {
        super::qpack_static::verify_post_exchange(
            &self.request.headers,
            &self.response.headers,
            path,
        )
    }
}

/// Require one unambiguous, FIN-complete POST to a declared workload path,
/// with its paired 200 response and selected body length. A zero-body page
/// navigation must not be confused with the zero-body idle POST. Unknown or
/// dynamic QPACK remains a refusal, even on a competing request stream.
/// Client SETTINGS and both QPACK unidirectional streams must also be present.
pub fn selected_h3_frame_witness(
    client: &StreamReassembly,
    server: &StreamReassembly,
    expected_request_body_len: usize,
) -> Result<AuthenticatedH3FrameWitness, Error> {
    if expected_request_body_len > 1 << 20 {
        return Err(Error::Crypto("selected H3 workload body oversized"));
    }
    let mut settings = None;
    let mut encoder = None;
    let mut decoder = None;
    for stream_id in client.ids().filter(|id| id % 4 == 2) {
        let prefix = client
            .prefix(stream_id)
            .ok_or(Error::Crypto("H3 client unidirectional stream gap"))?;
        let mut cursor = 0usize;
        let kind = read_varint(prefix, &mut cursor)?;
        let target = match kind {
            0x00 => {
                h3_client_settings(prefix)?;
                &mut settings
            }
            0x02 => {
                h3_qpack_stream(prefix, 0x02)?;
                &mut encoder
            }
            0x03 => {
                h3_qpack_stream(prefix, 0x03)?;
                &mut decoder
            }
            _ => continue,
        };
        if target.replace(prefix.to_vec()).is_some() {
            return Err(Error::Crypto(
                "duplicate H3 client unidirectional stream type",
            ));
        }
    }
    let mut selected = None;
    for stream_id in client.ids().filter(|id| id % 4 == 0) {
        let Some(request_bytes) = client.complete(stream_id) else {
            continue;
        };
        let Ok(request) = h3_message(request_bytes) else {
            continue;
        };
        if request.body.len() != expected_request_body_len {
            continue;
        }
        let fields = super::qpack_static::decode_static(&request.headers)?;
        match fields.method.as_deref() {
            Some("GET") => continue,
            Some("POST") => {}
            _ => return Err(Error::Crypto("selected H3 request method refused")),
        }
        let path = fields
            .path
            .as_deref()
            .ok_or(Error::Crypto("selected H3 POST path missing"))?;
        if !matches!(path, "/short" | "/bulk" | "/idle") {
            return Err(Error::Crypto("selected H3 POST path refused"));
        }
        let response_bytes = server
            .complete(stream_id)
            .ok_or(Error::Crypto("selected H3 response FIN or bytes missing"))?;
        let response = h3_message(response_bytes)?;
        super::qpack_static::verify_post_exchange(&request.headers, &response.headers, path)?;
        if selected.replace((stream_id, request, response)).is_some() {
            return Err(Error::Crypto("selected H3 request stream ambiguous"));
        }
    }
    let (request_stream_id, request, response) =
        selected.ok_or(Error::Crypto("selected H3 request/response FIN missing"))?;
    Ok(AuthenticatedH3FrameWitness {
        request_stream_id,
        client_settings: settings.ok_or(Error::Crypto("H3 client SETTINGS stream missing"))?,
        client_qpack_encoder: encoder.ok_or(Error::Crypto("H3 client QPACK encoder missing"))?,
        client_qpack_decoder: decoder.ok_or(Error::Crypto("H3 client QPACK decoder missing"))?,
        request,
        response,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::keys_from_secret;
    use quinn_proto::crypto::{HeaderKey, PacketKey};

    const DCID: &[u8] = b"server01";
    const SECRET: [u8; 32] = [0x42; 32];

    fn sealed(packet_number: u64, plaintext: &[u8]) -> Vec<u8> {
        sealed_for(packet_number, plaintext, DCID, &SECRET)
    }

    fn sealed_for(packet_number: u64, plaintext: &[u8], dcid: &[u8], secret: &[u8]) -> Vec<u8> {
        let (packet_key, header_key) = keys_from_secret(Suite::Aes128Gcm, secret);
        let mut packet = vec![0x41]; // QUIC v1 short header, two-byte PN.
        packet.extend_from_slice(dcid);
        packet.extend_from_slice(&(packet_number as u16).to_be_bytes());
        let header_len = packet.len();
        packet.extend_from_slice(plaintext);
        packet.extend_from_slice(&[0; 16]);
        packet_key.encrypt(packet_number, &mut packet, header_len);
        header_key.encrypt(1 + dcid.len(), &mut packet);
        packet
    }

    #[test]
    fn authenticates_selected_short_header_and_full_packet_number() {
        let payload = [0x0a; 48];
        let packet = sealed(65_537, &payload);
        let decoded = decode_one_rtt(&packet, DCID, Suite::Aes128Gcm, &SECRET, Some(65_535))
            .expect("valid AEAD tag and packet number");
        assert_eq!(decoded.packet_number, 65_537);
        assert_eq!(decoded.plaintext, payload);
    }

    #[test]
    fn refuses_wrong_secret_tag_and_flow() {
        let packet = sealed(7, &[0x04; 48]);
        assert!(decode_one_rtt(&packet, DCID, Suite::Aes128Gcm, &[0x43; 32], None).is_err());
        assert!(decode_one_rtt(&packet, b"foreign1", Suite::Aes128Gcm, &SECRET, None).is_err());
        let mut tampered = packet;
        *tampered.last_mut().unwrap() ^= 1;
        assert!(decode_one_rtt(&tampered, DCID, Suite::Aes128Gcm, &SECRET, None).is_err());
    }

    #[test]
    fn parses_bounded_authenticated_stream_frames() {
        // PING, ACK with no ranges, then STREAM 0 at offset 0 with FIN.
        let plain = [
            0x01, 0x02, 0x01, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x03, b'P', b'O', b'S',
        ];
        let packet = sealed(9, &plain);
        let decoded = decode_one_rtt(&packet, DCID, Suite::Aes128Gcm, &SECRET, None).unwrap();
        let fragments = stream_fragments(&decoded.plaintext).unwrap();
        assert_eq!(
            fragments,
            vec![StreamFragment {
                stream_id: 0,
                offset: 0,
                fin: true,
                data: b"POS".to_vec(),
            }]
        );
        assert!(stream_fragments(&[0x0e, 0x00, 0x05, b'A']).is_err());
        assert!(stream_fragments(&[0x2f]).is_err());
    }

    #[test]
    fn reassembles_out_of_order_stream_and_rejects_conflicting_retransmission() {
        let mut streams = StreamReassembly::default();
        streams
            .push(&StreamFragment {
                stream_id: 0,
                offset: 3,
                fin: true,
                data: b"T".to_vec(),
            })
            .unwrap();
        assert!(streams.complete(0).is_none());
        streams
            .push(&StreamFragment {
                stream_id: 0,
                offset: 0,
                fin: false,
                data: b"POS".to_vec(),
            })
            .unwrap();
        assert_eq!(streams.complete(0), Some(b"POST".as_slice()));
        assert!(streams
            .push(&StreamFragment {
                stream_id: 0,
                offset: 1,
                fin: false,
                data: b"X".to_vec(),
            })
            .is_err());

        let mut premature_fin = StreamReassembly::default();
        premature_fin
            .push(&StreamFragment {
                stream_id: 1,
                offset: 9,
                fin: false,
                data: b"late".to_vec(),
            })
            .unwrap();
        assert!(premature_fin
            .push(&StreamFragment {
                stream_id: 1,
                offset: 0,
                fin: true,
                data: b"early".to_vec(),
            })
            .is_err());
    }

    #[test]
    fn keylog_is_selected_by_authenticated_client_hello_random() {
        let random = [0x12; 32];
        let mut hello = vec![1, 0, 0, 34, 3, 3];
        hello.extend_from_slice(&random);
        assert_eq!(client_hello_random(&hello).unwrap(), random);
        let keylog = format!(
            "CLIENT_TRAFFIC_SECRET_0 {} {}\nSERVER_TRAFFIC_SECRET_0 {} {}\n",
            hex::encode(random),
            hex::encode([0x42; 32]),
            hex::encode(random),
            hex::encode([0x43; 32]),
        );
        let selected = selected_keylog_secrets(keylog.as_bytes(), &random, Suite::Aes128Gcm)
            .expect("one pair for selected Initial ClientHello");
        assert_eq!(selected.client.as_slice(), &[0x42; 32]);
        assert_eq!(selected.server.as_slice(), &[0x43; 32]);
        let foreign = [0x13; 32];
        assert!(selected_keylog_secrets(keylog.as_bytes(), &foreign, Suite::Aes128Gcm).is_err());
        let duplicate = format!("{keylog}{}", keylog.lines().next().unwrap());
        assert!(selected_keylog_secrets(duplicate.as_bytes(), &random, Suite::Aes128Gcm).is_err());
        assert!(client_hello_random(&hello[..hello.len() - 1]).is_err());
    }

    #[test]
    fn selected_flow_refuses_foreign_cid_replay_and_cid_rotation() {
        let tuple = SelectedUdpTuple {
            client: SocketAddr::from(([10, 0, 0, 2], 44333)),
            server: SocketAddr::from(([10, 0, 0, 1], 443)),
        };
        let mut flow = SelectedOneRttFlow::new(DCID, b"client01", tuple).unwrap();
        let packet = sealed(7, &[0x01; 40]);
        assert!(flow
            .decode(
                PacketDirection::ClientToServer,
                tuple.client,
                tuple.server,
                &packet,
                Suite::Aes128Gcm,
                &SECRET
            )
            .is_ok());
        assert!(flow
            .decode(
                PacketDirection::ClientToServer,
                tuple.client,
                tuple.server,
                &packet,
                Suite::Aes128Gcm,
                &SECRET
            )
            .is_err());
        assert!(flow
            .decode(
                PacketDirection::ServerToClient,
                tuple.server,
                tuple.client,
                &packet,
                Suite::Aes128Gcm,
                &SECRET
            )
            .is_err());
        let server_packet = sealed_for(7, &[0x01; 40], b"client01", &SECRET);
        assert!(flow
            .decode(
                PacketDirection::ServerToClient,
                tuple.server,
                tuple.client,
                &server_packet,
                Suite::Aes128Gcm,
                &SECRET
            )
            .is_ok());
        assert!(flow
            .decode(
                PacketDirection::ServerToClient,
                tuple.server,
                tuple.client,
                &server_packet,
                Suite::Aes128Gcm,
                &SECRET
            )
            .is_err());
        let foreign_tuple = SelectedOneRttFlow::new(DCID, b"client01", tuple)
            .unwrap()
            .decode(
                PacketDirection::ClientToServer,
                SocketAddr::from(([10, 0, 0, 3], 44333)),
                tuple.server,
                &packet,
                Suite::Aes128Gcm,
                &SECRET,
            );
        assert!(foreign_tuple.is_err());
        assert!(stream_fragments(&[0x18]).is_err());
        assert!(stream_fragments(&[0x19]).is_err());
    }

    #[test]
    fn zero_length_client_scid_is_bound_by_udp_tuple_and_aead() {
        let tuple = SelectedUdpTuple {
            client: SocketAddr::from(([10, 0, 0, 2], 45678)),
            server: SocketAddr::from(([10, 0, 0, 1], 443)),
        };
        let mut flow = SelectedOneRttFlow::new(DCID, b"", tuple).unwrap();
        let server_packet = sealed_for(5, &[0x01; 40], b"", &SECRET);
        assert!(flow
            .decode(
                PacketDirection::ServerToClient,
                tuple.server,
                tuple.client,
                &server_packet,
                Suite::Aes128Gcm,
                &SECRET,
            )
            .is_ok());
        assert!(flow
            .decode(
                PacketDirection::ServerToClient,
                tuple.server,
                SocketAddr::from(([10, 0, 0, 3], 45678)),
                &server_packet,
                Suite::Aes128Gcm,
                &SECRET,
            )
            .is_err());
    }

    #[test]
    fn h3_requires_fin_complete_headers_data_and_client_settings() {
        let mut request = StreamReassembly::default();
        request
            .push(&StreamFragment {
                stream_id: 0,
                offset: 0,
                fin: false,
                data: vec![0x01, 0x02, 0xaa, 0xbb, 0x00, 0x04, b'P', b'O', b'S'],
            })
            .unwrap();
        assert!(request.complete(0).is_none());
        request
            .push(&StreamFragment {
                stream_id: 0,
                offset: 9,
                fin: true,
                data: b"T".to_vec(),
            })
            .unwrap();
        let parsed = h3_message(request.complete(0).unwrap()).unwrap();
        assert_eq!(parsed.headers, [0xaa, 0xbb]);
        assert_eq!(parsed.body, b"POST");
        assert!(h3_message(&[0x00, 0x01, 0x7f]).is_err());
        assert!(h3_message(&[0x01, 0x04, 0xaa]).is_err());
        assert!(h3_message(&[0x01, 0x02, 0xaa, 0xbb, 0x00, 0x04, b'P']).is_err());

        assert_eq!(
            h3_client_settings(&[0x00, 0x04, 0x04, 0x01, 0x01, 0x07, 0x00]).unwrap(),
            &[0x01, 0x01, 0x07, 0x00]
        );
        assert!(h3_client_settings(&[0x00, 0x04, 0x04, 0x01, 0x01, 0x01, 0x02]).is_err());
        assert!(h3_client_settings(&[0x00, 0x04, 0x02, 0x02, 0x00]).is_err());
        assert_eq!(
            h3_qpack_stream(&[0x02, 0x10, 0x20], 0x02).unwrap(),
            &[0x10, 0x20]
        );
        assert!(h3_qpack_stream(&[0x03, 0x10], 0x02).is_err());
    }

    #[test]
    fn selected_h3_frame_witness_requires_request_response_fin_and_control_qpack() {
        let mut client = StreamReassembly::default();
        let mut server = StreamReassembly::default();
        for (stream_id, data) in [
            (2, vec![0x00, 0x04, 0x02, 0x01, 0x01]),
            (6, vec![0x02]),
            (10, vec![0x03]),
        ] {
            client
                .push(&StreamFragment {
                    stream_id,
                    offset: 0,
                    fin: false,
                    data,
                })
                .unwrap();
        }
        client
            .push(&StreamFragment {
                stream_id: 0,
                offset: 0,
                fin: true,
                data: vec![
                    0x01, 0x0b, 0x00, 0x00, 0xd4, 0x51, 0x06, b'/', b's', b'h', b'o', b'r', b't',
                    0x00, 0x04, b'P', b'O', b'S', b'T',
                ],
            })
            .unwrap();
        assert!(selected_h3_frame_witness(&client, &server, 4).is_err());
        server
            .push(&StreamFragment {
                stream_id: 0,
                offset: 0,
                fin: true,
                data: vec![0x01, 0x03, 0x00, 0x00, 0xd9, 0x00, 0x02, b'O', b'K'],
            })
            .unwrap();
        let mut witness = selected_h3_frame_witness(&client, &server, 4).unwrap();
        assert_eq!(witness.request_stream_id, 0);
        assert_eq!(witness.request.body, b"POST");
        assert_eq!(witness.response.body, b"OK");
        assert!(selected_h3_frame_witness(&client, &server, 3).is_err());
        assert!(witness.verify_selected_post("/short").is_ok());
        witness.request.headers[2] = 0xd1; // A GET cannot be the selected POST.
        assert!(witness.verify_selected_post("/short").is_err());
        witness.request.headers[2] = 0xd4;
        assert!(witness.verify_selected_post("/short").is_ok());
    }

    #[test]
    fn idle_post_is_selected_after_zero_body_page_navigation() {
        let mut client = StreamReassembly::default();
        let mut server = StreamReassembly::default();
        for (stream_id, data) in [
            (2, vec![0x00, 0x04, 0x02, 0x01, 0x01]),
            (6, vec![0x02]),
            (10, vec![0x03]),
        ] {
            client
                .push(&StreamFragment {
                    stream_id,
                    offset: 0,
                    fin: false,
                    data,
                })
                .unwrap();
        }
        // Navigation GET /page and fetch POST /idle both have zero request
        // body. Selecting by body length alone confuses these two streams.
        for (stream_id, request_headers, response_body) in [
            (
                0,
                vec![0x00, 0x00, 0xd1, 0x51, 0x05, b'/', b'p', b'a', b'g', b'e'],
                b"page".as_slice(),
            ),
            (
                4,
                vec![0x00, 0x00, 0xd4, 0x51, 0x05, b'/', b'i', b'd', b'l', b'e'],
                b"".as_slice(),
            ),
        ] {
            let mut request = vec![0x01, request_headers.len() as u8];
            request.extend_from_slice(&request_headers);
            client
                .push(&StreamFragment {
                    stream_id,
                    offset: 0,
                    fin: true,
                    data: request,
                })
                .unwrap();
            let mut response = vec![0x01, 0x03, 0x00, 0x00, 0xd9];
            if !response_body.is_empty() {
                response.extend_from_slice(&[0x00, response_body.len() as u8]);
                response.extend_from_slice(response_body);
            }
            server
                .push(&StreamFragment {
                    stream_id,
                    offset: 0,
                    fin: true,
                    data: response,
                })
                .unwrap();
        }
        let witness = selected_h3_frame_witness(&client, &server, 0).unwrap();
        assert_eq!(witness.request_stream_id(), 4);
        witness.verify_selected_post("/idle").unwrap();

        let mut dynamic_client = StreamReassembly::default();
        for (stream_id, data) in [
            (2, vec![0x00, 0x04, 0x02, 0x01, 0x01]),
            (6, vec![0x02]),
            (10, vec![0x03]),
        ] {
            dynamic_client
                .push(&StreamFragment {
                    stream_id,
                    offset: 0,
                    fin: false,
                    data,
                })
                .unwrap();
        }
        dynamic_client
            .push(&StreamFragment {
                stream_id: 0,
                offset: 0,
                fin: true,
                data: vec![0x01, 0x03, 0x00, 0x00, 0x80], // Dynamic QPACK reference.
            })
            .unwrap();
        dynamic_client
            .push(&StreamFragment {
                stream_id: 4,
                offset: 0,
                fin: true,
                data: vec![
                    0x01, 0x0a, 0x00, 0x00, 0xd4, 0x51, 0x05, b'/', b'i', b'd', b'l', b'e',
                ],
            })
            .unwrap();
        assert!(selected_h3_frame_witness(&dynamic_client, &server, 0).is_err());
    }

    #[test]
    fn long_header_coalescing_extracts_only_final_aead_checked_short_packet() {
        let short = sealed(11, &[0x01; 40]);
        assert_eq!(final_short_packet(&short).unwrap(), Some(short.as_slice()));
        let mut coalesced = vec![0xc0, 0, 0, 0, 1, 0, 0, 0, 17];
        coalesced.extend_from_slice(&[0; 17]);
        assert!(final_short_packet(&coalesced).unwrap().is_none());
        coalesced.extend_from_slice(&short);
        let selected = final_short_packet(&coalesced).unwrap().unwrap();
        assert_eq!(selected, short);
        assert!(decode_one_rtt(selected, DCID, Suite::Aes128Gcm, &SECRET, None).is_ok());
        let mut truncated = coalesced;
        truncated.truncate(20);
        assert!(final_short_packet(&truncated).is_err());
    }
}
