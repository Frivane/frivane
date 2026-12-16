//! One device has 128 relay sessions, and every TCP flow and UDP socket of
//! its apps takes one. A UDP flow keeps its session for a minute after its
//! last packet. Programs that open a socket per datagram (torrents, games,
//! DNS over a foreign resolver) therefore filled all of them, and for the
//! rest of that minute new TCP connections failed too: "outer http/2 pool
//! has no stream slot", 110 of 208 connects in the Windows guest.
use super::*;
use std::sync::atomic::AtomicUsize;

/// The relay's sessions per device, and what four connections of 32 streams
/// carry. The client does not learn another value.
const RELAY_SESSIONS: usize = 128;
/// UDP ports with a meaning in these tests; any other port is one-shot.
const CALL: u16 = 5004;
const BROADCAST: u16 = 5006;
const SINGLE: u16 = 9000;

/// The device's sessions at the relay. Past the limit an open fails at once,
/// as the carrier pool's does.
#[derive(Clone, Default)]
pub(super) struct Sessions {
    limit: Option<usize>,
    open: Arc<AtomicUsize>,
    /// (port, opened or closed) of every UDP session.
    udp: Arc<Mutex<Vec<(u16, bool)>>>,
}
pub(super) struct Session(Sessions, Option<u16>);
impl Sessions {
    fn limited() -> Self {
        Self {
            limit: Some(RELAY_SESSIONS),
            ..Self::default()
        }
    }
    pub(super) fn open(&self, udp: Option<u16>) -> anyhow::Result<Session> {
        let limit = self.limit.unwrap_or(usize::MAX);
        self.open
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < limit).then_some(n + 1)
            })
            .map_err(|_| anyhow::anyhow!("outer http/2 pool has no stream slot"))?;
        if let Some(port) = udp {
            self.udp.lock().unwrap().push((port, true));
        }
        Ok(Session(self.clone(), udp))
    }
    fn count(&self, port: u16, opened: bool) -> usize {
        let udp = self.udp.lock().unwrap();
        udp.iter().filter(|e| **e == (port, opened)).count()
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::AcqRel);
        if let Some(port) = self.1 {
            self.0.udp.lock().unwrap().push((port, false));
        }
    }
}

/// The far side of a UDP flow: `BROADCAST` speaks without being asked, every
/// other port never answers.
pub(super) async fn relay_side(
    host: &str,
    port: u16,
    incoming: mpsc::Sender<UdpPacket>,
) -> anyhow::Result<()> {
    if port != BROADCAST {
        return std::future::pending().await;
    }
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let target = ConnectTarget {
            host: host.to_owned(),
            port,
        };
        let payload = b"frame".to_vec();
        incoming.send(UdpPacket { target, payload }).await?;
    }
}

fn udp4(sport: u16, dport: u16) -> Vec<u8> {
    let mut u = vec![0u8; 8];
    u[0..2].copy_from_slice(&sport.to_be_bytes());
    u[2..4].copy_from_slice(&dport.to_be_bytes());
    u[4..6].copy_from_slice(&13u16.to_be_bytes());
    u.extend_from_slice(b"datum");
    ipv4([192, 0, 2, 10], 17, u, 6)
}

fn engine(sessions: &Sessions) -> Engine {
    let services = Hosts {
        sessions: sessions.clone(),
        ..Hosts::default()
    };
    Engine::start_services(None, 256, Duration::from_secs(300), services)
}

/// Send one datagram from each of `count` new sockets and let the engine
/// settle.
fn one_shot_sockets(engine: &Engine, first: u16, count: u16) {
    for sport in first..first + count {
        engine.send(udp4(sport, SINGLE));
    }
    thread::sleep(Duration::from_millis(500));
}

fn connects(engine: &Engine, first: u16, count: u16) {
    for sport in first..first + count {
        let ip = Ipv4Addr::new(192, 0, 2, 20);
        assert_eq!(engine.connect(ip, sport), "192.0.2.20", "TCP from {sport}");
    }
}

#[test]
fn one_shot_udp_sockets_leave_new_tcp_connections_their_sessions() {
    let sessions = Sessions::limited();
    let engine = engine(&sessions);
    one_shot_sockets(&engine, 20_000, 200);
    connects(&engine, 41_100, 20);
    engine.stop();
}

/// Only silence loses a place. A call whose app sends, and a broadcast whose
/// relay side sends, keep theirs; while nothing has been silent long enough
/// the new UDP flow is the one refused, not TCP.
#[test]
fn a_quiet_udp_flow_gives_way_and_a_speaking_one_keeps_its_session() {
    let sessions = Sessions::limited();
    let engine = engine(&sessions);
    engine.send(udp4(30_000, BROADCAST));
    engine.send(udp4(30_001, CALL));
    // The engine serves waiting ports in no fixed order: let these two in
    // before the crowd, or one of them is the flow that is refused.
    let started = Instant::now();
    while sessions.count(CALL, true) + sessions.count(BROADCAST, true) < 2 {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "no call to keep"
        );
        thread::sleep(Duration::from_millis(20));
    }
    one_shot_sockets(&engine, 20_000, 200);
    let before = sessions.count(SINGLE, true);
    assert!(before < 200, "{before} one-shot sockets hold a session");
    one_shot_sockets(&engine, 21_000, 20);
    assert_eq!(sessions.count(SINGLE, true), before, "UDP past its share");
    assert_eq!(sessions.count(SINGLE, false), 0, "a fresh flow was closed");
    connects(&engine, 41_200, 4);

    for _ in 0..24 {
        engine.send(udp4(30_001, CALL));
        thread::sleep(Duration::from_millis(500));
    }
    one_shot_sockets(&engine, 22_000, 20);
    assert_eq!(sessions.count(SINGLE, true), before + 20);
    assert_eq!(sessions.count(SINGLE, false), 20, "one silent flow each");
    for port in [CALL, BROADCAST] {
        assert_eq!(sessions.count(port, true), 1, "port {port}");
        assert_eq!(sessions.count(port, false), 0, "port {port}");
    }
    connects(&engine, 41_300, 4);
    engine.stop();
}
