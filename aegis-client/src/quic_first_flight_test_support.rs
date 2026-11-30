//! First-flight conformance properties, not a saved browser packet replay.
#[path = "quic_first_flight_decode_tests.rs"]
mod decode;
use decode::{Frame, Packet};
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

pub struct Flight {
    pub packets: Vec<Packet>,
    pub times: Vec<Duration>,
    pub ended: Option<Duration>,
}

pub async fn capture(
    config: quinn::ClientConfig,
    endpoint_config: quinn::EndpointConfig,
    timing: bool,
) -> Flight {
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = sink.local_addr().unwrap();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    let endpoint =
        quinn::Endpoint::new(endpoint_config, None, udp, Arc::new(quinn::TokioRuntime)).unwrap();
    let start = Instant::now();
    let mut connecting = Box::pin(endpoint.connect_with(config, address, "127.0.0.1").unwrap());
    let deadline = tokio::time::Instant::now() + Duration::from_millis(5400);
    let mut out = Flight {
        packets: Vec::new(),
        times: Vec::new(),
        ended: None,
    };
    let mut bytes = [0u8; 65535];
    loop {
        tokio::select! {
            data=sink.recv(&mut bytes)=>{
                let n=data.unwrap();
                let packet=decode::decode(&bytes[..n]);out.times.push(start.elapsed());out.packets.push(packet);
                if !timing && complete(&out.packets).is_some() {break;}
            }
            result=&mut connecting=>{assert!(result.is_err(),"unanswered sink cannot authenticate");out.ended=Some(start.elapsed());break;}
            _=tokio::time::sleep_until(deadline)=>break,
        }
    }
    endpoint.close(quinn::VarInt::from_u32(0), b"test complete");
    out
}

fn complete(packets: &[Packet]) -> Option<Vec<u8>> {
    let mut bytes = BTreeMap::new();
    for packet in packets {
        for frame in &packet.frames {
            if let Frame::Crypto(off, data) = frame {
                for (n, b) in data.iter().enumerate() {
                    if let Some(old) = bytes.insert(off + n, *b) {
                        assert_eq!(old, *b);
                    }
                }
            }
        }
    }
    let size = 4
        + usize::from(*bytes.get(&1)?) * 65536
        + usize::from(*bytes.get(&2)?) * 256
        + usize::from(*bytes.get(&3)?);
    (0..size).map(|n| bytes.get(&n).copied()).collect()
}

fn width(value: usize) -> usize {
    if value < 64 {
        1
    } else if value < 16384 {
        2
    } else {
        4
    }
}
fn header(off: usize, len: usize) -> usize {
    1 + width(off) + width(len)
}
fn ranges(packet: &Packet) -> Vec<(usize, usize)> {
    let mut out = packet
        .frames
        .iter()
        .filter_map(|f| match f {
            Frame::Crypto(o, d) => Some((*o, d.len())),
            _ => None,
        })
        .collect::<Vec<_>>();
    out.sort_unstable();
    out
}
fn runs(leaves: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    for &(off, n) in leaves {
        if let Some(last) = out.last_mut() {
            assert!(off >= last.0 + last.1);
            if off == last.0 + last.1 {
                last.1 += n;
                continue;
            }
        }
        out.push((off, n));
    }
    out
}

pub fn assert_shape(flight: &Flight) {
    let message = complete(&flight.packets).expect("complete actual ClientHello");
    let size = message.len();
    assert_eq!(
        flight.packets.len(),
        2,
        "measured Chrome-sized fresh hello family"
    );
    let first = &flight.packets[0];
    assert_eq!(first.dcid.len(), 8, "Initial DCID is public on the wire");
    assert_eq!(first.datagram, 1250);
    let bases0 = runs(&ranges(first));
    assert_eq!(bases0.len(), 2);
    assert_eq!(bases0[0].0, 0);
    assert!((55..=86).contains(&bases0[0].1));
    assert_eq!(bases0[1].0 + bases0[1].1, size);
    let m = header(size - 1, size);
    let other = first.plain - m;
    let count = (size + m).div_ceil(other);
    let first_data = (size + m).div_ceil(count) - m;
    assert_eq!(bases0.iter().map(|(_, n)| n).sum::<usize>(), first_data);
    let bases = [
        bases0.clone(),
        vec![(bases0[0].1, bases0[1].0 - bases0[0].1)],
    ];
    for (n, (packet, base)) in flight.packets.iter().zip(bases).enumerate() {
        assert_layout(packet, &base, n);
    }
}

fn assert_layout(packet: &Packet, base: &[(usize, usize)], n: usize) {
    assert_eq!(packet.datagram, 1250, "actual Initial UDP payload size");
    assert_eq!(packet.dcid.len(), 8);
    assert!(packet.scid.is_empty());
    assert_eq!(packet.number, (n + 1) as u64);
    assert!((1..=4).contains(&packet.width));
    assert_eq!(packet.header, 18 + packet.width);
    assert_eq!(packet.plain, 1250 - 16 - packet.header);
    let leaves = ranges(packet);
    assert_eq!(runs(&leaves), base);
    let splits = leaves.len() - base.len();
    assert!(splits <= 10);
    let base_cost = base.iter().map(|&(o, n)| n + header(o, n)).sum::<usize>();
    let cost = leaves.iter().map(|&(o, n)| n + header(o, n)).sum::<usize>();
    assert!(cost >= base_cost && cost <= packet.plain);
    let initial = packet.plain - base_cost;
    let after = packet.plain - cost;
    let threshold = header(
        base.iter().map(|(o, n)| o + n).max().unwrap(),
        base.iter().map(|(o, n)| o + n).max().unwrap() - base[0].0,
    );
    let pings = packet
        .frames
        .iter()
        .filter(|f| matches!(f, Frame::Ping))
        .count();
    let padding = packet
        .frames
        .iter()
        .filter_map(|f| {
            if let Frame::Padding(n) = f {
                assert!(*n > 0);
                Some(n)
            } else {
                None
            }
        })
        .sum::<usize>();
    if initial == 0 {
        assert_eq!(splits, 0);
        assert_eq!(pings, 0);
    } else {
        if splits == 0 {
            assert!(initial < threshold || base.iter().any(|(_, n)| *n == 1));
        }
        if splits > 0 {
            let last = leaves
                .windows(2)
                .filter(|w| w[0].0 + w[0].1 == w[1].0)
                .map(|w| {
                    header(w[0].0, w[0].1) + header(w[1].0, w[1].1)
                        - header(w[0].0, w[0].1 + w[1].1)
                })
                .max()
                .unwrap();
            assert!(after + last >= threshold);
        }
        if splits == 1 {
            assert!(after < threshold || leaves.iter().any(|(_, n)| *n == 1));
        }
        assert!(if after < 2 {
            pings == after
        } else {
            (2..=10.min(after)).contains(&pings)
        });
    }
    assert_eq!(padding + pings, after);
    assert_eq!(cost + pings + padding, packet.plain);
}

pub fn assert_timing(flight: &Flight) {
    assert!(
        flight.packets.len() >= 5,
        "two original + three unanswered probes"
    );
    for (packet, pn) in flight.packets.iter().take(5).zip([1, 2, 4, 6, 8]) {
        assert_eq!(packet.number, pn);
        assert_eq!(packet.datagram, 1250);
        assert_eq!(packet.dcid.len(), 8);
        assert!(packet.scid.is_empty());
    }
    assert!(
        flight.packets.len() <= 6,
        "no additional silent-peer probe burst"
    );
    for probe in flight.packets.iter().skip(2).take(3) {
        let crypto = probe
            .frames
            .iter()
            .filter(|f| matches!(f, Frame::Crypto(..)))
            .count();
        assert!(crypto <= 12, "probe re-split earlier fragments: {crypto}");
    }
    for (index, lo, hi) in [(2, 150, 600), (3, 650, 1300), (4, 1650, 2700)] {
        assert!(
            (Duration::from_millis(lo)..=Duration::from_millis(hi)).contains(&flight.times[index]),
            "probe timestamp {:?}",
            flight.times[index]
        );
    }
    let ended = flight
        .ended
        .expect("actual connection must fail without a server reply");
    assert!(
        (Duration::from_millis(3500)..=Duration::from_millis(4900)).contains(&ended),
        "failure at {ended:?}"
    );
}

// Shared with the library tests, which have no rustls control of their own.
#[allow(dead_code)]
pub fn assert_standard(flight: &Flight) {
    let packet = flight.packets.first().expect("actual rustls Initial");
    assert_eq!(packet.datagram, 1200);
    assert_eq!(packet.dcid.len(), 20);
    assert_eq!(packet.number, 0);
}

/// Explicit lab actor mode: the external Chrome receiver owns the target socket.
pub async fn external_probe(config: quinn::ClientConfig, endpoint_config: quinn::EndpointConfig) {
    let peer = std::env::var("AEGIS_QUIC_FIRST_FLIGHT_PEER")
        .expect("explicit lab peer")
        .parse::<std::net::SocketAddr>()
        .unwrap();
    assert!(
        peer.ip().is_ipv4() && peer.ip().is_loopback() && peer.port() != 0,
        "lab loopback only"
    );
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let endpoint =
        quinn::Endpoint::new(endpoint_config, None, socket, Arc::new(quinn::TokioRuntime)).unwrap();
    let connecting = endpoint.connect_with(config, peer, "127.0.0.1").unwrap();
    let result = tokio::time::timeout(Duration::from_millis(5400), connecting).await;
    assert!(
        matches!(result, Ok(Err(_))),
        "unanswered lab handshake must fail within budget"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    endpoint.close(quinn::VarInt::from_u32(0), b"lab probe done");
}
