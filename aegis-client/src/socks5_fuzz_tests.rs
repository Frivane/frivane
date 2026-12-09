//! Finding 90: bounded, deterministic fuzz of the SOCKS5 greeting, RFC 1929
//! sub-negotiation, request and UDP datagram parsers. Each generated input is
//! checked against an independent model of the outcome and of the exact bytes
//! the parser may consume, so a panic, a hang, an over-read past the declared
//! structure or a read beyond the u8-bounded field sizes fails the case. The
//! stream parsers run on real loopback sockets with fragmented writes.
use super::*;
use proptest::prelude::*;
use proptest::test_runner::{Config, FileFailurePersistence, RngSeed, TestRunner};
use tokio::net::TcpListener;
use tokio::time::{timeout, Duration};

/// VER CMD RSV ATYP, a domain length byte, 255 domain bytes and the port.
const MAX_REQUEST: usize = 4 + 1 + 255 + 2;
/// VER NMETHODS and at most 255 methods.
const MAX_GREETING: usize = 2 + 255;
/// VER ULEN UNAME PLEN PASSWD with u8 lengths.
const MAX_RFC1929: usize = 2 + 255 + 1 + 255;
// Synthetic fixture credentials; no deployment authentication material.
const FUZZ_USER: &str = "fuzz-fixture";
const FUZZ_PASSWORD: &str = "synthetic-fuzz-password";

fn runner(seed: u64, cases: u32) -> TestRunner {
    TestRunner::new(Config {
        cases,
        rng_seed: RngSeed::Fixed(seed),
        failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
        max_shrink_iters: 512,
        ..Config::default()
    })
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// The bytes a parser left unread after it returned, and what it wrote back.
struct Exchange<T> {
    result: std::io::Result<T>,
    consumed: usize,
    replies: Vec<u8>,
}

/// Write `input` in `fragments`-sized pieces on a fresh loopback connection,
/// half-close, and run `parse` on the accepted socket under a deadline.
async fn exchange<T, F, Fut>(
    listener: &TcpListener,
    input: &[u8],
    fragments: &[usize],
    parse: F,
) -> Exchange<T>
where
    F: FnOnce(TcpStream) -> Fut,
    Fut: std::future::Future<Output = (std::io::Result<T>, TcpStream)>,
{
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    client.set_nodelay(true).unwrap();
    let (server, _) = listener.accept().await.unwrap();
    let (mut client_read, mut client_write) = client.split();
    let writer = async {
        let mut offset = 0;
        for size in fragments.iter().cycle() {
            if offset >= input.len() {
                break;
            }
            let end = (offset + size).min(input.len());
            client_write.write_all(&input[offset..end]).await.unwrap();
            client_write.flush().await.unwrap();
            offset = end;
            tokio::task::yield_now().await;
        }
        client_write.shutdown().await.unwrap();
    };
    let parser = async {
        let (result, mut server) = timeout(Duration::from_secs(2), parse(server))
            .await
            .expect("SOCKS parser must not wait past a half-closed peer");
        let mut rest = Vec::new();
        timeout(Duration::from_secs(2), server.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
        (result, rest)
    };
    let ((), (result, rest)) = tokio::join!(writer, parser);
    let mut replies = Vec::new();
    timeout(
        Duration::from_secs(2),
        client_read.read_to_end(&mut replies),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(rest.len() <= input.len());
    Exchange {
        result,
        consumed: input.len() - rest.len(),
        replies,
    }
}

fn fragments() -> impl Strategy<Value = Vec<usize>> {
    proptest::collection::vec(1usize..=17, 1..=6)
}

/// Fully random bytes, or a header with chosen and random fields followed by
/// random bytes, optionally truncated or extended with trailing bytes.
fn framed(head: impl Strategy<Value = Vec<u8>>) -> impl Strategy<Value = Vec<u8>> {
    let shaped = (
        head,
        proptest::collection::vec(any::<u8>(), 0..=300),
        any::<u16>(),
    )
        .prop_map(|(mut bytes, body, cut)| {
            bytes.extend_from_slice(&body);
            if cut.is_multiple_of(3) {
                bytes.truncate(usize::from(cut / 3) % (bytes.len() + 1));
            }
            bytes
        });
    prop_oneof![proptest::collection::vec(any::<u8>(), 0..=320), shaped]
}

fn request_bytes() -> impl Strategy<Value = Vec<u8>> {
    framed(
        (
            prop_oneof![3 => Just(5u8), 1 => any::<u8>()],
            prop_oneof![2 => Just(1u8), 2 => Just(3u8), 1 => any::<u8>()],
            any::<u8>(),
            prop_oneof![2 => Just(1u8), 2 => Just(3u8), 2 => Just(4u8), 1 => any::<u8>()],
            prop_oneof![Just(None::<u8>), (0u8..=255).prop_map(Some)],
        )
            .prop_map(|(version, command, reserved, atyp, length)| {
                let mut head = vec![version, command, reserved, atyp];
                head.extend(length);
                head
            }),
    )
}

#[derive(Debug, PartialEq, Eq)]
enum RequestModel {
    Connect(ConnectTarget),
    /// Audit F48: UDP ASSOCIATE keeps its declared DST.ADDR/DST.PORT.
    UdpAssociate(DeclaredUdpSource),
    CommandNotSupported,
    InvalidData,
    Eof,
}

/// Independent model of `read_client_request`: its outcome and the exact
/// number of bytes it consumes before returning.
fn model_request(input: &[u8]) -> (RequestModel, usize) {
    if input.len() < 4 {
        return (RequestModel::Eof, input.len());
    }
    if input[0] != 5 {
        return (RequestModel::InvalidData, 4);
    }
    let command = input[1];
    let address = match input[3] {
        1 => Some(4 + 4 + 2),
        4 => Some(4 + 16 + 2),
        3 => Some(match input.get(4) {
            Some(length) => 4 + 1 + usize::from(*length) + 2,
            None => 5,
        }),
        _ => None,
    };
    let Some(required) = address else {
        let outcome = if matches!(command, 1 | 3) {
            RequestModel::InvalidData
        } else {
            RequestModel::CommandNotSupported
        };
        return (outcome, 4);
    };
    let consumed = required.min(input.len());
    if !matches!(command, 1 | 3) {
        return (RequestModel::CommandNotSupported, consumed);
    }
    if input.len() < required {
        return (RequestModel::Eof, consumed);
    }
    let port = u16::from_be_bytes([input[required - 2], input[required - 1]]);
    let host = match input[3] {
        1 => Ipv4Addr::new(input[4], input[5], input[6], input[7]).to_string(),
        4 => Ipv6Addr::from(<[u8; 16]>::try_from(&input[4..20]).unwrap()).to_string(),
        _ => String::from_utf8_lossy(&input[5..required - 2]).into_owned(),
    };
    if command == 3 {
        // Audit F48 (RFC 1928 section 4): the request declares the datagram
        // source. Only an IP literal is admitted, without DNS, after the whole
        // address was read; an unspecified address or a zero port declares
        // nothing for that field.
        let Ok(ip) = host.parse::<IpAddr>() else {
            return (RequestModel::InvalidData, consumed);
        };
        let declared = DeclaredUdpSource {
            ip: (!ip.to_canonical().is_unspecified()).then_some(ip),
            port: NonZeroU16::new(port),
        };
        return (RequestModel::UdpAssociate(declared), consumed);
    }
    (
        RequestModel::Connect(ConnectTarget { host, port }),
        consumed,
    )
}

fn observed_request(result: std::io::Result<ClientRequest>) -> RequestModel {
    match result {
        Ok(ClientRequest::Connect(target)) => RequestModel::Connect(target),
        Ok(ClientRequest::UdpAssociate(declared)) => RequestModel::UdpAssociate(declared),
        Err(error) => match classify_request_read_error(&error) {
            RequestReadFailureReply::CommandNotSupported => RequestModel::CommandNotSupported,
            RequestReadFailureReply::GeneralFailure => match error.kind() {
                std::io::ErrorKind::UnexpectedEof => RequestModel::Eof,
                std::io::ErrorKind::InvalidData => RequestModel::InvalidData,
                other => panic!("unexpected request error kind {other:?}"),
            },
        },
    }
}

#[test]
fn socks_request_parser_matches_bounded_model_under_fragmentation() {
    let rt = runtime();
    let listener = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    runner(0x5ec5_0090_0000_0001, 256)
        .run(&(request_bytes(), fragments()), |(input, pieces)| {
            let (expected, consumed) = model_request(&input);
            prop_assert!(consumed <= MAX_REQUEST);
            let seen = rt.block_on(exchange(
                &listener,
                &input,
                &pieces,
                |mut server| async move {
                    let result = read_client_request(&mut server).await;
                    (result, server)
                },
            ));
            prop_assert_eq!(observed_request(seen.result), expected);
            prop_assert_eq!(seen.consumed, consumed);
            prop_assert!(seen.replies.is_empty());
            Ok(())
        })
        .unwrap();
}

fn greeting_bytes(with_credentials: bool) -> impl Strategy<Value = Vec<u8>> {
    let methods = prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..=8),
        proptest::collection::vec(any::<u8>(), 0..=255),
        Just(vec![2u8]),
        Just(vec![0u8, 2]),
    ];
    let credentials = (
        prop_oneof![3 => Just(1u8), 1 => any::<u8>()],
        prop_oneof![
            3 => Just(FUZZ_USER.as_bytes().to_vec()),
            1 => proptest::collection::vec(any::<u8>(), 0..=40)
        ],
        prop_oneof![
            3 => Just(FUZZ_PASSWORD.as_bytes().to_vec()),
            1 => proptest::collection::vec(any::<u8>(), 0..=40)
        ],
        prop_oneof![3 => Just(true), 1 => Just(false)],
    )
        .prop_map(|(version, user, password, honest_lengths)| {
            let mut bytes = vec![version];
            let user_length = if honest_lengths {
                user.len() as u8
            } else {
                user.len().wrapping_mul(7) as u8
            };
            bytes.push(user_length);
            bytes.extend_from_slice(&user);
            bytes.push(password.len() as u8);
            bytes.extend_from_slice(&password);
            bytes
        });
    framed(
        (
            prop_oneof![3 => Just(5u8), 1 => any::<u8>()],
            methods,
            prop_oneof![3 => Just(true), 1 => Just(false)],
            credentials,
        )
            .prop_map(move |(version, methods, honest_count, credentials)| {
                let count = if honest_count {
                    methods.len() as u8
                } else {
                    methods.len().wrapping_add(3) as u8
                };
                let mut bytes = vec![version, count];
                bytes.extend_from_slice(&methods);
                if with_credentials {
                    bytes.extend_from_slice(&credentials);
                }
                bytes
            }),
    )
}

#[derive(Debug, PartialEq, Eq)]
enum HandshakeModel {
    Accepted,
    Rejected,
    InvalidData,
    Eof,
}

fn observed_handshake(result: std::io::Result<()>) -> HandshakeModel {
    match result {
        Ok(()) => HandshakeModel::Accepted,
        Err(error) => match error.kind() {
            std::io::ErrorKind::PermissionDenied => HandshakeModel::Rejected,
            std::io::ErrorKind::InvalidData => HandshakeModel::InvalidData,
            std::io::ErrorKind::UnexpectedEof => HandshakeModel::Eof,
            other => panic!("unexpected handshake error kind {other:?}"),
        },
    }
}

/// Independent model of `handshake_no_auth`.
fn model_no_auth(input: &[u8]) -> (HandshakeModel, usize, Vec<u8>) {
    if input.len() < 2 {
        return (HandshakeModel::Eof, input.len(), Vec::new());
    }
    if input[0] != 5 {
        return (HandshakeModel::InvalidData, 2, Vec::new());
    }
    let required = 2 + usize::from(input[1]);
    if input.len() < required {
        return (HandshakeModel::Eof, input.len(), Vec::new());
    }
    (HandshakeModel::Accepted, required, vec![5, 0])
}

/// Independent model of the RFC 1929 `handshake` for the fixture credentials.
/// Rejection closes silently: only method selection may precede an auth refusal.
fn model_auth(input: &[u8]) -> (HandshakeModel, usize, Vec<u8>) {
    if input.len() < 2 {
        return (HandshakeModel::Eof, input.len(), Vec::new());
    }
    if input[0] != 5 {
        return (HandshakeModel::InvalidData, 2, Vec::new());
    }
    let offset = 2 + usize::from(input[1]);
    if input.len() < offset {
        return (HandshakeModel::Eof, input.len(), Vec::new());
    }
    if !input[2..offset].contains(&2) {
        return (HandshakeModel::Rejected, offset, Vec::new());
    }
    let selected = vec![5, 2];
    if input.len() < offset + 2 {
        return (HandshakeModel::Eof, input.len(), selected);
    }
    if input[offset] != 1 {
        return (HandshakeModel::InvalidData, offset + 2, selected);
    }
    let user_end = offset + 2 + usize::from(input[offset + 1]);
    if input.len() <= user_end {
        return (HandshakeModel::Eof, input.len(), selected);
    }
    let password_end = user_end + 1 + usize::from(input[user_end]);
    if input.len() < password_end {
        return (HandshakeModel::Eof, input.len(), selected);
    }
    let user = &input[offset + 2..user_end];
    let password = &input[user_end + 1..password_end];
    let accepted = user == FUZZ_USER.as_bytes() && password == FUZZ_PASSWORD.as_bytes();
    let mut replies = selected;
    if accepted {
        replies.extend_from_slice(&[1, 0]);
    }
    let outcome = if accepted {
        HandshakeModel::Accepted
    } else {
        HandshakeModel::Rejected
    };
    (outcome, password_end, replies)
}

#[test]
fn socks_greeting_and_rfc1929_parsers_match_bounded_model_under_fragmentation() {
    let rt = runtime();
    let listener = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let auth = |input: &[u8], pieces: &[usize]| {
        rt.block_on(exchange(
            &listener,
            input,
            pieces,
            |mut server| async move {
                let cfg = SocksAuthCfg::from_config(FUZZ_PASSWORD, Some(FUZZ_USER));
                let result = handshake(&mut server, Some(&cfg)).await;
                (result, server)
            },
        ))
    };
    let accepted = std::cell::Cell::new(0u32);
    runner(0x5ec5_0090_0000_0002, 256)
        .run(&(greeting_bytes(true), fragments()), |(input, pieces)| {
            let (expected, consumed, replies) = model_auth(&input);
            prop_assert!(consumed <= MAX_GREETING + MAX_RFC1929);
            if expected == HandshakeModel::Accepted {
                accepted.set(accepted.get() + 1);
            }
            let seen = auth(&input, &pieces);
            prop_assert_eq!(observed_handshake(seen.result), expected);
            prop_assert_eq!(seen.consumed, consumed);
            prop_assert_eq!(seen.replies, replies);
            Ok(())
        })
        .unwrap();
    // The fixed seed reaches the accepting branch, not only refusals.
    assert!(
        accepted.get() > 0,
        "generator never produced valid credentials"
    );
    let mut valid = vec![5, 2, 0, 2, 1, FUZZ_USER.len() as u8];
    valid.extend_from_slice(FUZZ_USER.as_bytes());
    valid.push(FUZZ_PASSWORD.len() as u8);
    valid.extend_from_slice(FUZZ_PASSWORD.as_bytes());
    valid.extend_from_slice(&[5, 1, 0, 1]);
    let seen = auth(&valid, &[1]);
    assert_eq!(observed_handshake(seen.result), HandshakeModel::Accepted);
    assert_eq!(seen.consumed, valid.len() - 4);
    assert_eq!(seen.replies, [5, 2, 1, 0]);

    runner(0x5ec5_0090_0000_0003, 128)
        .run(&(greeting_bytes(false), fragments()), |(input, pieces)| {
            let (expected, consumed, replies) = model_no_auth(&input);
            prop_assert!(consumed <= MAX_GREETING);
            let seen = rt.block_on(exchange(
                &listener,
                &input,
                &pieces,
                |mut server| async move {
                    let result = handshake(&mut server, None).await;
                    (result, server)
                },
            ));
            prop_assert_eq!(observed_handshake(seen.result), expected);
            prop_assert_eq!(seen.consumed, consumed);
            prop_assert_eq!(seen.replies, replies);
            Ok(())
        })
        .unwrap();
}

fn udp_bytes() -> impl Strategy<Value = Vec<u8>> {
    framed(
        (
            prop_oneof![3 => Just([0u8, 0, 0]), 1 => any::<[u8; 3]>()],
            prop_oneof![2 => Just(1u8), 2 => Just(3u8), 2 => Just(4u8), 1 => any::<u8>()],
            prop_oneof![Just(None::<u8>), (0u8..=255).prop_map(Some)],
        )
            .prop_map(|(reserved, atyp, length)| {
                let mut head = reserved.to_vec();
                head.push(atyp);
                head.extend(length);
                head
            }),
    )
}

/// Independent model of `parse_udp_packet`: the decoded packet, if any.
fn model_udp(input: &[u8]) -> Option<UdpPacket> {
    if input.len() < 4 || input[..3] != [0, 0, 0] {
        return None;
    }
    let header = match input[3] {
        1 => 10,
        4 => 22,
        3 => 5 + usize::from(*input.get(4)?) + 2,
        _ => return None,
    };
    if input.len() < header {
        return None;
    }
    let host = match input[3] {
        1 => Ipv4Addr::new(input[4], input[5], input[6], input[7]).to_string(),
        4 => Ipv6Addr::from(<[u8; 16]>::try_from(&input[4..20]).unwrap()).to_string(),
        _ => String::from_utf8_lossy(&input[5..header - 2]).into_owned(),
    };
    Some(UdpPacket {
        target: ConnectTarget {
            host,
            port: u16::from_be_bytes([input[header - 2], input[header - 1]]),
        },
        payload: input[header..].to_vec(),
    })
}

#[test]
fn socks_udp_parser_is_total_and_matches_bounded_model() {
    runner(0x5ec5_0090_0000_0004, 1024)
        .run(&udp_bytes(), |input| {
            let parsed = parse_udp_packet(&input).ok();
            prop_assert_eq!(&parsed, &model_udp(&input));
            if let Some(packet) = parsed {
                let header = input.len() - packet.payload.len();
                prop_assert!(header <= MAX_REQUEST);
            }
            Ok(())
        })
        .unwrap();
}

fn canonical_target() -> impl Strategy<Value = ConnectTarget> {
    let host = prop_oneof![
        any::<[u8; 4]>().prop_map(|ip| Ipv4Addr::from(ip).to_string()),
        any::<[u8; 16]>().prop_map(|ip| Ipv6Addr::from(ip).to_string()),
        "[a-z0-9.-]{1,255}".prop_filter("domain, not an address literal", |host| {
            host.parse::<std::net::IpAddr>().is_err()
        }),
    ];
    (host, any::<u16>()).prop_map(|(host, port)| ConnectTarget { host, port })
}

#[test]
fn socks_udp_encode_parse_roundtrip_and_oversized_domain_refusal() {
    runner(0x5ec5_0090_0000_0005, 512)
        .run(
            &(
                canonical_target(),
                proptest::collection::vec(any::<u8>(), 0..=64),
            ),
            |(target, payload)| {
                let packet = encode_udp_packet(&target, &payload).unwrap();
                prop_assert!(packet.len() - payload.len() <= MAX_REQUEST);
                prop_assert_eq!(
                    parse_udp_packet(&packet).unwrap(),
                    UdpPacket { target, payload }
                );
                Ok(())
            },
        )
        .unwrap();
    let oversized = ConnectTarget {
        host: "a".repeat(256),
        port: 53,
    };
    assert_eq!(
        encode_udp_packet(&oversized, b"").unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
}
