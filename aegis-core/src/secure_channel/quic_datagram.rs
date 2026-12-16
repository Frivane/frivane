//! Enrolled UDP data plane: HTTP Datagrams (quarter stream ID, context 0)
//! with independent directional keys bound to the authenticated inner TLS.
//! The reliable inner channel remains the authorization/lifetime owner.
use super::datagram;
use bytes::{BufMut, Bytes, BytesMut};
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, KeyInit, Nonce,
};
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use zeroize::Zeroizing;

pub const HEADER: &str = "aegis-udp-datagram";
// Version 2 adds length-framed oversized UDP packets on the inner TLS stream.
// A version 1 peer cannot interpret this lane and must fall back before Open.
pub const VERSION: &str = "2";
pub const EXPORTER: &[u8] = b"EXPORTER-aegis-enrolled-udp-v1";
pub const OPEN_VERSION: u8 = 2;
const TAG: usize = 16;
const SEQUENCE: usize = 8;

fn varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    let size = 1usize << (first >> 6);
    let tail = bytes.get(1..size)?;
    let value = tail.iter().fold(u64::from(first & 0x3f), |value, byte| {
        (value << 8) | u64::from(*byte)
    });
    Some((value, size))
}

/// HTTP/3 permits non-minimal varints. The extension authenticates the exact
/// received header, after checking its decoded request and context binding.
fn http_prefix(bytes: &[u8], expected_quarter: u64) -> io::Result<Option<&[u8]>> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "udp_quic_datagram_invalid_http_header",
        )
    };
    let (quarter, offset) = varint(bytes).ok_or_else(invalid)?;
    if quarter > (1u64 << 60) - 1 {
        return Err(invalid());
    }
    if quarter != expected_quarter {
        return Ok(None);
    }
    let Some((context, size)) = varint(&bytes[offset..]) else {
        return Ok(None);
    };
    Ok((context == 0).then_some(&bytes[..offset + size]))
}

/// One CONNECT per dedicated connection. No route, target or grant is inferred
/// from receipt of a datagram. Only the authenticated Open activates this value.
#[derive(Clone)]
pub struct Binding {
    connection: quinn::Connection,
    prefix: Bytes,
    quarter: u64,
    queue_capacity: usize,
}

impl Binding {
    /// UDP datagrams the connection has received from the client so far:
    /// its own datagrams and the acknowledgements it sends while it only
    /// receives. It stops growing when the client's address is gone.
    pub fn received_packets(&self) -> u64 {
        self.connection.stats().udp_rx.datagrams
    }

    pub fn new(connection: quinn::Connection, stream_id: u64) -> io::Result<Self> {
        if stream_id > quinn::VarInt::MAX.into_inner() || !stream_id.is_multiple_of(4) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "udp_quic_datagram_invalid_stream",
            ));
        }
        let quarter = quinn::VarInt::from_u64(stream_id / 4).map_err(io::Error::other)?;
        let mut prefix = BytesMut::new();
        let value = quarter.into_inner();
        if value < 64 {
            prefix.put_u8(value as u8);
        } else if value < 16384 {
            prefix.put_u16(value as u16 | 0x4000);
        } else if value < 1 << 30 {
            prefix.put_u32(value as u32 | 0x80000000);
        } else {
            prefix.put_u64(value | 0xc000000000000000);
        }
        prefix.put_u8(0); // CONNECT-UDP context ID 0.
        if connection.max_datagram_size().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "udp_quic_datagram_not_negotiated",
            ));
        }
        let queue_capacity = connection.datagram_send_buffer_space();
        Ok(Self {
            connection,
            prefix: prefix.freeze(),
            quarter: value,
            queue_capacity,
        })
    }

    pub fn max_payload(&self) -> usize {
        self.connection
            .max_datagram_size()
            .unwrap_or(0)
            .saturating_sub(self.prefix.len() + SEQUENCE + TAG)
            .min(1200)
    }

    /// Only small packets reach the unreliable lane. Oversized local frames
    /// are routed to inner TLS before encryption or DATAGRAM queueing.
    fn check_size(&self, size: usize) -> io::Result<()> {
        let max = self.max_payload();
        if size > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("udp_quic_datagram_mtu_exceeded payload={size} max={max}"),
            ));
        }
        Ok(())
    }

    fn send(&self, codec: &mut Codec, payload: &[u8]) -> io::Result<()> {
        self.check_size(payload.len())?;
        let queued = self
            .queue_capacity
            .saturating_sub(self.connection.datagram_send_buffer_space());
        if queued + payload.len() + self.prefix.len() + SEQUENCE + TAG > 1280 {
            // Congestion is packet loss, never an unbounded voice backlog.
            return Ok(());
        }
        let encoded = codec.seal(&self.prefix, payload)?;
        self.connection
            .send_datagram(encoded)
            .map_err(io::Error::other)
    }

    async fn receive(&self, codec: &mut Codec) -> io::Result<Vec<u8>> {
        loop {
            let bytes = self
                .connection
                .read_datagram()
                .await
                .map_err(io::Error::other)?;
            let prefix = match http_prefix(&bytes, self.quarter) {
                Ok(Some(prefix)) => prefix,
                Ok(None) => continue,
                Err(error) => {
                    self.connection
                        .close(quinn::VarInt::from_u32(0x33), b"invalid HTTP Datagram");
                    return Err(error);
                }
            };
            if let Some(payload) = codec.open(prefix, &bytes) {
                if payload.len() <= 1200 {
                    return Ok(payload);
                }
            }
        }
    }
}

/// Exported material is zeroed on construction. Sequence space and keys are
/// unique to one inner TLS handshake, with different keys in each direction.
pub struct Keys {
    send: Codec,
    receive: Codec,
}
impl Keys {
    pub fn new(material: Zeroizing<[u8; 64]>, client: bool) -> Self {
        let (up, down) = material.split_at(32);
        let (send, receive) = if client { (up, down) } else { (down, up) };
        Self {
            send: Codec::new(send),
            receive: Codec::new(receive),
        }
    }
}

struct Codec {
    key: ChaCha20Poly1305,
    next: u64,
    high: Option<u64>,
    seen: u128,
}
impl Codec {
    fn new(key: &[u8]) -> Self {
        Self {
            key: ChaCha20Poly1305::new_from_slice(key).expect("fixed key size"),
            next: 0,
            high: None,
            seen: 0,
        }
    }
    fn nonce(seq: u64) -> [u8; 12] {
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&seq.to_be_bytes());
        nonce
    }
    fn seal(&mut self, prefix: &[u8], payload: &[u8]) -> io::Result<Bytes> {
        let seq = self.next;
        self.next = seq
            .checked_add(1)
            .ok_or_else(|| io::Error::other("udp_quic_datagram_sequence_exhausted"))?;
        let mut header = prefix.to_vec();
        header.extend_from_slice(&seq.to_be_bytes());
        let encrypted = self
            .key
            .encrypt(
                Nonce::from_slice(&Self::nonce(seq)),
                Payload {
                    msg: payload,
                    aad: &header,
                },
            )
            .map_err(|_| io::Error::other("udp_quic_datagram_encrypt_failed"))?;
        header.extend_from_slice(&encrypted);
        Ok(header.into())
    }
    fn open(&mut self, prefix: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
        let offset = prefix.len() + SEQUENCE;
        if bytes.len() < offset + TAG || !bytes.starts_with(prefix) {
            return None;
        }
        let seq = u64::from_be_bytes(bytes[prefix.len()..offset].try_into().ok()?);
        if let Some(high) = self.high {
            if seq <= high && (high - seq >= 128 || self.seen & (1 << (high - seq)) != 0) {
                return None;
            }
        }
        let payload = self
            .key
            .decrypt(
                Nonce::from_slice(&Self::nonce(seq)),
                Payload {
                    msg: &bytes[offset..],
                    aad: &bytes[..offset],
                },
            )
            .ok()?;
        match self.high {
            None => {
                self.high = Some(seq);
                self.seen = 1;
            }
            Some(high) if seq > high => {
                self.seen = if seq - high >= 128 {
                    1
                } else {
                    (self.seen << (seq - high)) | 1
                };
                self.high = Some(seq);
            }
            Some(high) => self.seen |= 1 << (high - seq),
        }
        Some(payload)
    }
}

type Failure = Arc<Mutex<Option<(io::ErrorKind, String)>>>;
#[path = "quic_datagram_reliable.rs"]
mod reliable;

#[path = "quic_datagram_io.rs"]
mod local_io;
pub use local_io::DatagramIo;

/// Requires version 2 negotiation at both ends. Oversized frames stay on the
/// authenticated inner TLS stream without changing the target socket.
/// The caller owns/polls the returned future with its existing carrier driver
/// and WorkGate. Dropping that owner drops TLS, the UDP reader and all buffers.
pub fn channel<S>(
    binding: Binding,
    keys: Keys,
    mut control: S,
) -> (
    DatagramIo,
    impl std::future::Future<Output = io::Result<()>> + Send,
)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (app, wire) = tokio::io::duplex(128 * 1024);
    let failure = Failure::default();
    let observed = failure.clone();
    let data = DatagramIo {
        io: app,
        failure,
        binding: binding.clone(),
        send: keys.send,
        frame: Vec::new(),
        length: None,
        pending: Vec::new(),
        pending_offset: 0,
    };
    let pump = async move {
        // Keep the local writer alive until the failure has been published:
        // a racing application reader must not mistake pump failure for EOF.
        let mut wire = wire;
        let result = reliable::run(binding, keys.receive, &mut control, &mut wire).await;
        let ended = match &result {
            Err(error) => (error.kind(), error.to_string()),
            Ok(()) => (
                io::ErrorKind::BrokenPipe,
                "udp_quic_datagram_control_closed".into(),
            ),
        };
        *observed.lock().unwrap_or_else(|e| e.into_inner()) = Some(ended);
        let _ =
            tokio::time::timeout(std::time::Duration::from_millis(500), control.shutdown()).await;
        result
    };
    (data, pump)
}

#[cfg(test)]
#[path = "quic_datagram_tests.rs"]
mod tests;
