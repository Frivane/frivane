//! AEGIS: the browser-family request shape options of the client builder.
//! Unset (or set to the fork's own default) they change no byte; set, they
//! write the Firefox shape. The client talks to an in-memory pipe whose far
//! end only reads.

use super::{Builder, PseudoHeaderOrder, RequestPriority};
use crate::hpack::{Decoder, Header};
use bytes::{Bytes, BytesMut};
use http::{Method, Request};
use std::io::Cursor;
use std::ops::ControlFlow;
use tokio::io::{AsyncReadExt, DuplexStream};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const HEADERS: u8 = 0x1;
const DATA: u8 = 0x0;
const WINDOW_UPDATE: u8 = 0x8;
const PRIORITY_FLAG: u8 = 0x20;
const FIREFOX_STREAM_WINDOW_INCREMENT: u32 = 12_451_840;

use super::PseudoHeaderField::{Authority, Method as M, Path, Scheme};

/// (type, flags, stream id, payload) of every complete frame after the
/// preface.
type RawFrame = (u8, u8, u32, Vec<u8>);

fn parse(bytes: &[u8]) -> Vec<RawFrame> {
    let mut out = Vec::new();
    if bytes.len() < PREFACE.len() {
        return out;
    }
    assert_eq!(&bytes[..PREFACE.len()], PREFACE);
    let mut at = PREFACE.len();
    while at + 9 <= bytes.len() {
        let length = u32::from_be_bytes([0, bytes[at], bytes[at + 1], bytes[at + 2]]) as usize;
        if at + 9 + length > bytes.len() {
            break;
        }
        let stream = u32::from_be_bytes(bytes[at + 5..at + 9].try_into().unwrap());
        let payload = bytes[at + 9..at + 9 + length].to_vec();
        out.push((bytes[at + 3], bytes[at + 4], stream & 0x7fff_ffff, payload));
        at += 9 + length;
    }
    out
}

async fn read_until(wire: &mut DuplexStream, done: impl Fn(&[RawFrame]) -> bool) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    while !done(&parse(&bytes)) {
        let read = wire.read(&mut chunk).await.unwrap();
        assert!(read > 0, "the client closed before the expected frames");
        bytes.extend_from_slice(&chunk[..read]);
    }
    bytes
}

fn request(method: Method, priority: Option<RequestPriority>) -> Request<()> {
    let mut request = Request::builder()
        .method(method)
        .uri("https://relay.test/a/b?c")
        .header("user-agent", "aegis-test")
        .body(())
        .unwrap();
    if let Some(priority) = priority {
        request.extensions_mut().insert(priority);
    }
    request
}

/// The client's bytes for one GET and one POST with a one-byte body, read
/// until the POST's DATA frame.
async fn client_bytes(
    configure: impl FnOnce(&mut Builder),
    priorities: [Option<RequestPriority>; 2],
) -> Vec<u8> {
    let (io, mut wire) = tokio::io::duplex(1 << 16);
    let mut builder = Builder::new();
    configure(&mut builder);
    let (mut client, connection) = builder.handshake::<_, Bytes>(io).await.unwrap();
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let (_get, _) = client
        .send_request(request(Method::GET, priorities[0]), true)
        .unwrap();
    let (_post, mut body) = client
        .send_request(request(Method::POST, priorities[1]), false)
        .unwrap();
    body.send_data(Bytes::from_static(b"x"), true).unwrap();
    let bytes = read_until(&mut wire, |frames| {
        frames.iter().any(|(kind, _, _, _)| *kind == DATA)
    })
    .await;
    driver.abort();
    bytes
}

/// HEADERS frames in order: (stream, priority prefix, pseudo-header names).
fn requests(frames: &[RawFrame]) -> Vec<(u32, Option<[u8; 5]>, Vec<&'static str>)> {
    let mut decoder = Decoder::new(4096);
    let mut out = Vec::new();
    for (_, flags, stream, payload) in frames.iter().filter(|frame| frame.0 == HEADERS) {
        let (prefix, block) = if flags & PRIORITY_FLAG != 0 {
            (Some(payload[..5].try_into().unwrap()), &payload[5..])
        } else {
            (None, &payload[..])
        };
        let mut names = Vec::new();
        let mut block = BytesMut::from(block);
        decoder
            .decode(&mut Cursor::new(&mut block), |header| {
                match header {
                    Header::Method(_) => names.push(":method"),
                    Header::Scheme(_) => names.push(":scheme"),
                    Header::Authority(_) => names.push(":authority"),
                    Header::Path(_) => names.push(":path"),
                    _ => {}
                }
                ControlFlow::Continue(())
            })
            .unwrap();
        out.push((*stream, prefix, names));
    }
    out
}

fn chrome_like(builder: &mut Builder) {
    builder.headers_priority(0, 219, true);
}

/// Inert: the options in their default form leave every byte unchanged, and
/// that is the fork's Chrome shape (stream 1, `:method :authority :scheme
/// :path`, the connection priority, no stream WINDOW_UPDATE).
#[tokio::test]
async fn default_forms_change_no_byte() {
    let plain = client_bytes(chrome_like, [None, None]).await;
    let defaults = client_bytes(
        |builder| {
            chrome_like(builder);
            let order = PseudoHeaderOrder::new([M, Authority, Scheme, Path]).unwrap();
            builder.aegis_pseudo_header_order(order);
            assert!(builder.aegis_first_stream_id(1));
        },
        [None, None],
    )
    .await;
    assert_eq!(plain, defaults);
    let frames = parse(&plain);
    assert!(!frames
        .iter()
        .any(|(kind, _, stream, _)| *kind == WINDOW_UPDATE && *stream != 0));
    let sent = requests(&frames);
    assert_eq!(sent.len(), 2);
    for (index, (stream, prefix, names)) in sent.iter().enumerate() {
        assert_eq!(*stream, 1 + 2 * index as u32);
        assert_eq!(*prefix, Some([0x80, 0, 0, 0, 219]));
        assert_eq!(names, &[":method", ":authority", ":scheme", ":path"]);
    }
}

/// Firefox: `:method :path :authority :scheme`, streams 3 and 5, weight
/// octets 41 (navigation) and 21 (fetch POST), non-exclusive on stream 0,
/// and a stream WINDOW_UPDATE right behind each HEADERS, before DATA.
#[tokio::test]
async fn firefox_shape_is_written() {
    let navigation = RequestPriority {
        dependency: 0,
        weight: 41,
        exclusive: false,
    };
    let fetch = RequestPriority {
        weight: 21,
        ..navigation
    };
    let bytes = client_bytes(
        |builder| {
            let order = PseudoHeaderOrder::new([M, Path, Authority, Scheme]).unwrap();
            builder.aegis_pseudo_header_order(order);
            assert!(builder.aegis_first_stream_id(3));
            assert!(builder.aegis_stream_window_update(FIREFOX_STREAM_WINDOW_INCREMENT));
        },
        [Some(navigation), Some(fetch)],
    )
    .await;
    let frames = parse(&bytes);
    let sent = requests(&frames);
    assert_eq!(sent.len(), 2);
    for ((stream, prefix, names), weight) in sent.iter().zip([41u8, 21]) {
        assert_eq!(names, &[":method", ":path", ":authority", ":scheme"]);
        assert_eq!(*prefix, Some([0, 0, 0, 0, weight]), "stream {stream}");
    }
    assert_eq!([sent[0].0, sent[1].0], [3, 5]);
    for stream in [3u32, 5] {
        let on_stream: Vec<&RawFrame> = frames.iter().filter(|f| f.2 == stream).collect();
        assert_eq!(on_stream[0].0, HEADERS);
        assert_eq!(on_stream[1].0, WINDOW_UPDATE, "stream {stream}");
        assert_eq!(
            on_stream[1].3,
            FIREFOX_STREAM_WINDOW_INCREMENT.to_be_bytes()
        );
    }
    let post_data = frames.iter().position(|f| f.0 == DATA).unwrap();
    let post_update = frames
        .iter()
        .position(|f| f.0 == WINDOW_UPDATE && f.2 == 5)
        .unwrap();
    assert!(post_update < post_data, "WINDOW_UPDATE precedes DATA");
}

#[test]
fn invalid_options_are_refused() {
    assert!(PseudoHeaderOrder::new([M, M, Scheme, Path]).is_none());
    let mut builder = Builder::new();
    let initial = builder.stream_id;
    for id in [0, 2, 1 << 31, (1 << 31) + 1, u32::MAX] {
        assert!(!builder.aegis_first_stream_id(id));
        assert_eq!(builder.stream_id, initial);
    }
    assert!(!builder.aegis_stream_window_update(0));
    assert!(!builder.aegis_stream_window_update(1 << 31));
}
