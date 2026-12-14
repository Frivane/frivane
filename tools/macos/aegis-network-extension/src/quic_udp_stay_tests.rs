//! UDP over enrolled QUIC that one answer or a refused address must not move
//! to HTTP/2: neither for the rest of the session, nor, through the carrier
//! memory, for the TCP of every later start.
use crate::{
    carrier_failover::{forget, inspect, profile_identity},
    carrier_memory::tests::private_temp,
    carrier_network,
    provider_session::{
        relay::{production_bridge, recorder, runtime, start_armed_within},
        SessionHandle,
    },
    quic_session_tests::{alone_in, relays, Relays},
};
use aegis_client::packet_engine::services::RelayServices;
use aegis_core::brain::carrier_failover::{CarrierSignal, CarrierState, NetworkKey};
use std::time::{Duration, Instant};
use tokio::{runtime::Runtime, sync::mpsc};

const QUIC: usize = 0;
const H2: usize = 1;
/// A port whose Open the relay ends without a status.
const REFUSED: u16 = 3_000;

fn alone(name: &str) -> bool {
    alone_in(module_path!(), name)
}

/// One installed provider: a known access network, a memory directory and
/// the profile its controller is kept under.
struct Provider {
    relays: Relays,
    runtime: Runtime,
    network: NetworkKey,
    profile: [u8; 32],
}

/// One armed session of it.
struct Running<'a> {
    provider: &'a Provider,
    session: SessionHandle,
    held: crate::provider_session::relay::ArmedHandles,
}

impl Provider {
    fn installed() -> Self {
        let relays = relays();
        let network = NetworkKey::derive(&[7; 32], &[b"a synthetic access network"]);
        carrier_network::publish_for_test(network);
        let memory = private_temp("udp-stay", 0o700);
        assert!(aegis_client::carrier_session::install_carrier_memory_directory(&memory));
        Self {
            profile: profile_identity(relays.tree.profile_sha256()),
            runtime: runtime(),
            network,
            relays,
        }
    }

    fn active(&self) -> Option<usize> {
        inspect(self.profile, |held| held.active(self.network)).unwrap()
    }

    fn state(&self, pin: usize) -> CarrierState {
        let now = Instant::now();
        inspect(self.profile, |held| held.state(self.network, pin, now)).unwrap()
    }

    fn signal(&self, pin: usize) -> Option<CarrierSignal> {
        inspect(self.profile, |held| held.last_signal(self.network, pin)).unwrap()
    }

    fn start(&self) -> Running<'_> {
        let (session, phases, held) = start_armed_within(
            &self.relays.tree,
            production_bridge(),
            recorder().0,
            Duration::from_secs(10),
        );
        held.0.limiter().mark_epoch_running();
        std::mem::forget(phases);
        Running {
            provider: self,
            session,
            held,
        }
    }

    /// Where an association to `port` was opened: on QUIC, or else on HTTP/2.
    fn on_quic(&self, port: u16) -> bool {
        !self.relays.quic.served().opens(port).is_empty()
    }
}

impl Running<'_> {
    /// Whether one datagram to `port` came back on an association of its own.
    fn echo(&self, port: u16) -> bool {
        let services = self.held.0.clone();
        let settings = services.signed_relay();
        self.provider.runtime.block_on(async move {
            let (outbound, queued) = mpsc::channel(4);
            let (incoming, mut answers) = mpsc::channel(4);
            outbound.send(b"voice".to_vec()).await.unwrap();
            let flow = services.udp_flow(&settings, "192.0.2.7", port, queued, incoming);
            let answered = async {
                let answer = answers.recv().await;
                drop(outbound);
                answer.is_some_and(|packet| packet.payload == b"voice")
            };
            let both = async { tokio::join!(flow, answered).1 };
            tokio::time::timeout(Duration::from_secs(12), both)
                .await
                .unwrap_or(false)
        })
    }

    /// One association to `port` whose QUIC answer names no datagrams. What
    /// else the session dials meanwhile needs none.
    fn fall_back_once(&self, port: u16) {
        let served = self.provider.relays.quic.served();
        served.answer_plainly(usize::MAX);
        assert!(self.echo(port), "no fallback");
        served.answer_plainly(0);
        assert!(!self.provider.on_quic(port));
    }

    fn stop(mut self) {
        assert_eq!(self.session.refusal(), None);
        drop(self.held);
        assert!(self.session.try_join(Duration::from_secs(5)));
    }
}

/// What the build 71 report took for the cause. Five refused addresses in a
/// row are not held against QUIC, and the sixth association is on it.
#[test]
fn refused_addresses_leave_udp_on_quic() {
    if !alone("refused_addresses_leave_udp_on_quic") {
        return;
    }
    let provider = Provider::installed();
    let served = provider.relays.quic.served();
    served.refuse_port(REFUSED);
    let running = provider.start();
    for _ in 0..5 {
        assert!(!running.echo(REFUSED));
    }
    assert_eq!(served.opens(REFUSED).len(), 5);
    assert_eq!(provider.active(), Some(QUIC));
    assert_eq!(provider.signal(QUIC), None);
    assert!(running.echo(4_000) && provider.on_quic(4_000));
    assert_eq!(provider.relays.h2.streams(), 0);
    running.stop();
}

/// One answer without datagrams sends its own association to HTTP/2 and no
/// other: the next is on QUIC again, and QUIC stays the carrier in use.
#[test]
fn one_answer_without_datagrams_moves_one_association() {
    if !alone("one_answer_without_datagrams_moves_one_association") {
        return;
    }
    let provider = Provider::installed();
    let running = provider.start();
    assert!(running.echo(4_000) && provider.on_quic(4_000));
    running.fall_back_once(4_001);
    let active = provider.active();
    assert!(running.echo(4_002));
    println!(
        "QUICSESSION one plain answer: carrier in use {active:?}, next association on QUIC: {}",
        provider.on_quic(4_002)
    );
    assert!(provider.on_quic(4_002), "UDP stayed on HTTP/2");
    assert_eq!(active, Some(QUIC), "HTTP/2 was recorded as the choice");
    running.stop();
}

/// The start after it, in a new process, has its TCP on QUIC.
#[test]
fn a_udp_fallback_does_not_start_the_next_process_on_h2() {
    if !alone("a_udp_fallback_does_not_start_the_next_process_on_h2") {
        return;
    }
    let provider = Provider::installed();
    let running = provider.start();
    running.fall_back_once(4_001);
    running.stop();
    forget(provider.profile);
    let before = provider.relays.h2.streams();
    let running = provider.start();
    let streams = provider.relays.h2.streams() - before;
    println!(
        "QUICSESSION restarted: {streams} HTTP/2 streams, carrier in use {:?}",
        provider.active()
    );
    assert_eq!(streams, 0, "TCP started on HTTP/2");
    assert_eq!(provider.active(), Some(QUIC));
    running.stop();
}

/// Memory an earlier build left: HTTP/2 in use and nothing against QUIC. The
/// first start after the update is on QUIC already.
#[test]
fn memory_that_prefers_h2_without_a_reason_is_dropped() {
    if !alone("memory_that_prefers_h2_without_a_reason_is_dropped") {
        return;
    }
    let provider = Provider::installed();
    remember(&provider, None);
    let running = provider.start();
    assert_eq!(provider.relays.h2.streams(), 0, "TCP started on HTTP/2");
    assert_eq!(provider.active(), Some(QUIC));
    running.stop();
}

/// QUIC that did fail is remembered: the start after it is on HTTP/2.
#[test]
fn a_failed_quic_is_still_remembered() {
    if !alone("a_failed_quic_is_still_remembered") {
        return;
    }
    let provider = Provider::installed();
    remember(&provider, Some(CarrierSignal::DialTimeout));
    let running = provider.start();
    assert!(provider.relays.h2.streams() > 0);
    assert_eq!(provider.active(), Some(H2));
    assert_eq!(provider.signal(QUIC), Some(CarrierSignal::DialTimeout));
    running.stop();
}

/// Write the memory of a process that had HTTP/2 in use, after `fault` of
/// QUIC if there was one, and end that process.
fn remember(provider: &Provider, fault: Option<CarrierSignal>) {
    let policy = aegis_core::brain::carrier_failover::CarrierFailoverSettings::default();
    let carriers = crate::carrier_failover::SessionCarriers::plan(
        provider.profile,
        Some(&policy),
        2,
        provider.network,
    )
    .unwrap();
    if let Some(signal) = fault {
        carriers.ticket(QUIC).unwrap().fault(signal);
    }
    carriers.ticket(H2).unwrap().opened();
    assert_eq!(provider.active(), Some(H2));
    drop(carriers);
    forget(provider.profile);
}

/// The handshake count once it has not changed for one second (at most 10 s).
fn settled_connections(connections: &std::sync::atomic::AtomicUsize) -> usize {
    use std::sync::atomic::Ordering::SeqCst;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seen = connections.load(SeqCst);
    let mut since = Instant::now();
    while since.elapsed() < Duration::from_secs(1) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
        let now = connections.load(SeqCst);
        if now != seen {
            (seen, since) = (now, Instant::now());
        }
    }
    seen
}

/// A relay that never offers datagrams is asked twice, then left alone, and
/// its UDP works over HTTP/2.
#[test]
fn a_relay_without_datagrams_is_asked_twice() {
    if !alone("a_relay_without_datagrams_is_asked_twice") {
        return;
    }
    let provider = Provider::installed();
    let served = provider.relays.quic.served();
    let running = provider.start();
    served.answer_plainly(usize::MAX);
    assert!(running.echo(4_001) && running.echo(4_002));
    // The last QUIC handshake of these two asks can complete after UDP
    // already works over HTTP/2 (seen with opt-level 1 on macOS: 5, then 6).
    // Count once no handshake has completed for a full second.
    let asked = settled_connections(&served.connections);
    assert!(running.echo(4_003) && running.echo(4_004));
    assert_eq!(
        served.connections.load(std::sync::atomic::Ordering::SeqCst),
        asked,
        "asked again"
    );
    assert_eq!(provider.state(QUIC), CarrierState::Closed);
    running.stop();
}

/// No new QUIC dial completes: that is QUIC's own fault, so the association
/// is on HTTP/2, QUIC rests and HTTP/2 is the carrier in use.
#[test]
fn blocked_quic_still_moves_udp_to_h2() {
    if !alone("blocked_quic_still_moves_udp_to_h2") {
        return;
    }
    let provider = Provider::installed();
    let running = provider.start();
    // The session renews its lease on a connection it already has by then.
    std::thread::sleep(Duration::from_secs(4));
    provider.relays.quic.served().drop_strangers(true);
    assert!(running.echo(4_001), "{:?}", running.session.refusal());
    assert!(!provider.on_quic(4_001));
    assert_ne!(provider.state(QUIC), CarrierState::Closed);
    assert_eq!(provider.active(), Some(H2));
    assert!(provider.signal(QUIC).is_some());
    running.stop();
}
