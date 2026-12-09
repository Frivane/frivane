//! Q3 on the wire: the first `poll_transmit` of a fresh client, with and
//! without the Firefox opt-in. Without it the flight keeps quinn's shape
//! (every Initial padded inside the packet to the datagram, 20-byte DCID,
//! first packet number 0 is not visible here); with it every datagram is
//! 1252 bytes, holds one Initial and ends in zeros after the packet.
use crate::{
    crypto::{
        self, rustls::QuicClientConfig, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys,
        PacketKey,
    },
    transport_parameters::TransportParameters,
    ClientConfig, ConnectError, ConnectionId, Endpoint, EndpointConfig, Instant, Side,
    TransportError,
};
use std::{any::Any, sync::Arc};

/// The opt-in crypto: rustls underneath, `firefox_initial_flight` on.
struct Firefox(Arc<QuicClientConfig>);

impl crypto::ClientConfig for Firefox {
    fn firefox_initial_flight(&self) -> bool {
        true
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        let inner = self.0.clone().start_session(version, server_name, params)?;
        Ok(Box::new(FirefoxSession(inner)))
    }
}

struct FirefoxSession(Box<dyn crypto::Session>);

impl crypto::Session for FirefoxSession {
    fn firefox_initial_flight(&self) -> bool {
        true
    }
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        self.0.initial_keys(dst_cid, side)
    }
    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.0.handshake_data()
    }
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.0.peer_identity()
    }
    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        self.0.early_crypto()
    }
    fn early_data_accepted(&self) -> Option<bool> {
        self.0.early_data_accepted()
    }
    fn is_handshaking(&self) -> bool {
        self.0.is_handshaking()
    }
    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        self.0.read_handshake(buf)
    }
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.0.transport_parameters()
    }
    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        self.0.write_handshake(buf)
    }
    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.0.next_1rtt_keys()
    }
    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.0.is_valid_retry(orig_dst_cid, header, payload)
    }
    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.0.export_keying_material(output, label, context)
    }
}

fn rustls_client() -> Arc<QuicClientConfig> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certified.cert.der().clone()).unwrap();
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        crypto::rustls::configured_provider(),
    )
    .build()
    .unwrap();
    Arc::new(QuicClientConfig::new(verifier))
}

/// One parsed client Initial datagram: DCID length, where the packet ends
/// (header plus its Length field) and the datagram length.
#[derive(Debug)]
struct Datagram {
    dcid_len: usize,
    packet_end: usize,
    bytes: Vec<u8>,
}

fn varint(bytes: &[u8], at: &mut usize) -> usize {
    let len = 1 << (bytes[*at] >> 6);
    let mut value = usize::from(bytes[*at] & 0x3f);
    for byte in &bytes[*at + 1..*at + len] {
        value = (value << 8) | usize::from(*byte);
    }
    *at += len;
    value
}

fn parse(bytes: &[u8]) -> Datagram {
    assert_eq!(bytes[0] & 0xf0, 0xc0, "a long-header Initial leads");
    let mut at = 5;
    let dcid_len = usize::from(bytes[at]);
    at += 1 + dcid_len;
    at += 1 + usize::from(bytes[at]);
    let token = varint(bytes, &mut at);
    at += token;
    let length = varint(bytes, &mut at);
    Datagram {
        dcid_len,
        packet_end: at + length,
        bytes: bytes.to_vec(),
    }
}

/// The datagrams of the first `poll_transmit` of a fresh client.
fn first_flight(crypto: Arc<dyn crypto::ClientConfig>) -> Vec<Datagram> {
    let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
    let now = Instant::now();
    let (_, mut connection) = endpoint
        .connect(
            now,
            ClientConfig::new(crypto),
            "127.0.0.1:4433".parse().unwrap(),
            "localhost",
        )
        .unwrap();
    let mut buf = Vec::new();
    let transmit = connection
        .poll_transmit(now, 10, &mut buf)
        .expect("a first flight");
    let segment = transmit.segment_size.unwrap_or(transmit.size);
    buf[..transmit.size].chunks(segment).map(parse).collect()
}

/// Without the opt-in the client flight is quinn's: the Initial fills its
/// 1200-byte datagram (PADDING inside the packet) and the DCID is 20 bytes.
#[test]
fn q3_default_first_flight_is_unchanged() {
    for _ in 0..8 {
        let flight = first_flight(rustls_client());
        assert!(!flight.is_empty());
        for datagram in &flight {
            assert_eq!(datagram.bytes.len(), 1200);
            assert_eq!(datagram.packet_end, 1200, "padding is inside the packet");
            assert_eq!(datagram.dcid_len, 20);
        }
    }
}

/// With the opt-in every datagram is 1252 bytes, carries exactly one
/// Initial and ends in zero bytes after it; the DCID follows Q1.
#[test]
fn q3_firefox_first_flight_has_zeros_after_one_initial() {
    for _ in 0..8 {
        let flight = first_flight(Arc::new(Firefox(rustls_client())));
        assert!(!flight.is_empty());
        for datagram in &flight {
            assert_eq!(datagram.bytes.len(), 1252);
            assert!(datagram.packet_end < 1252, "{datagram:?}");
            assert!(datagram.bytes[datagram.packet_end..]
                .iter()
                .all(|byte| *byte == 0));
            assert!((8..=20).contains(&datagram.dcid_len));
        }
    }
}
