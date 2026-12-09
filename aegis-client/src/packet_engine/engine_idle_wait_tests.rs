//! A quiet engine on a device that can wait for readiness (the Android tun)
//! must stop waking every millisecond, and must still take the next packet
//! from an app at once.
//!
//! Android 2026-11-15: with the screen off and nothing flowing, the 1 ms pass
//! kept the process at 1-4 % of a core on the emulators (11-41 CPU ticks per
//! 10 s). Vendor battery managers stop apps that burn CPU in the background,
//! and a stopped process takes the VPN with it.
use super::*;
use crate::relay_runtime_types::{ConnectTarget, UdpPacket};
use aegis_client::packet_engine::services::{EngineEvent, EventSink, RelayWork};
use std::{sync::Mutex, thread};
use tokio::{net::TcpStream, sync::mpsc};

struct Quiet;
impl EventSink for Quiet {
    fn emit(&self, _: &'static str, _: EngineEvent, _: &'static str, _: serde_json::Value) {}
}
impl RelayServices for Quiet {
    fn tcp<'a>(
        &'a self,
        _: TcpStream,
        _: &'a RelaySettings,
        _: String,
        _: u16,
    ) -> RelayWork<'a, ()> {
        Box::pin(std::future::pending())
    }
    fn udp_once<'a>(
        &'a self,
        _: &'a RelaySettings,
        _: ConnectTarget,
        _: &'a [u8],
    ) -> RelayWork<'a, Vec<u8>> {
        Box::pin(std::future::pending())
    }
    fn udp_flow<'a>(
        &'a self,
        _: &'a RelaySettings,
        _: &'a str,
        _: u16,
        out: mpsc::Receiver<Vec<u8>>,
        incoming: mpsc::Sender<UdpPacket>,
    ) -> RelayWork<'a, ()> {
        Box::pin(async move {
            let _held = (out, incoming);
            std::future::pending().await
        })
    }
}

#[derive(Default)]
struct Log {
    /// Every `receive` call, as time since the engine started.
    passes: Vec<Duration>,
    /// Every `wait` call: when, and with what timeout.
    waits: Vec<(Duration, Duration)>,
    /// When a queued packet was taken, and how long it had waited.
    taken: Vec<Duration>,
}

type QueuedPackets = Arc<Mutex<VecDeque<(Instant, Vec<u8>)>>>;

#[derive(Clone)]
struct Device {
    start: Instant,
    idle: Option<Duration>,
    queue: QueuedPackets,
    log: Arc<Mutex<Log>>,
}

impl Device {
    fn new(idle: Option<Duration>) -> Self {
        Self {
            start: Instant::now(),
            idle,
            queue: Arc::default(),
            log: Arc::default(),
        }
    }
}

impl PacketIo for Device {
    fn receive(&mut self) -> io::Result<Option<Vec<u8>>> {
        let at = self.start.elapsed();
        let mut log = self.log.lock().unwrap();
        log.passes.push(at);
        let next = self.queue.lock().unwrap().pop_front();
        Ok(next.map(|(queued, packet)| {
            log.taken.push(queued.elapsed());
            packet
        }))
    }
    fn send(&mut self, _: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn idle_wait(&self) -> Option<Duration> {
        self.idle
    }
    /// Like `poll(2)` on a tun: returns as soon as a packet is queued.
    fn wait(&mut self, timeout: Duration, _bridges: &[&std::net::TcpStream]) {
        let at = self.start.elapsed();
        self.log.lock().unwrap().waits.push((at, timeout));
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if !self.queue.lock().unwrap().is_empty() {
                return;
            }
            thread::sleep(Duration::from_micros(200));
        }
    }
}

/// Runs an engine over `device` for `total`, calling `during` from another
/// thread after `at`.
fn run(
    device: Device,
    total: Duration,
    at: Duration,
    during: impl FnOnce(&Device) + Send + 'static,
) {
    let stop = Arc::new(AtomicBool::new(false));
    let engine = {
        let (mut device, stop) = (device.clone(), stop.clone());
        thread::spawn(move || {
            run_ready_with_services(
                &mut device,
                RelaySettings::default(),
                Arc::new(Quiet),
                stop,
                16,
                Duration::from_secs(30),
                1280,
                "127.0.0.1:9".parse().unwrap(),
                || {},
            )
        })
    };
    let poke = {
        let device = device.clone();
        thread::spawn(move || {
            thread::sleep(at);
            during(&device);
        })
    };
    thread::sleep(total);
    stop.store(true, Ordering::Release);
    poke.join().unwrap();
    engine.join().unwrap().unwrap();
}

/// A non-IP byte string: the engine reads it, counts it, drops it.
fn junk() -> Vec<u8> {
    vec![0u8; 8]
}

#[test]
fn a_quiet_tunnel_waits_on_the_device_instead_of_a_1ms_pass() {
    let device = Device::new(Some(Duration::from_millis(25)));
    let log = device.log.clone();
    run(device, Duration::from_millis(3_600), Duration::ZERO, |_| {});
    let log = log.lock().unwrap();
    let first_wait = log.waits.first().map(|(at, _)| *at);
    assert!(
        first_wait.is_some_and(|at| at >= ENGINE_HOT),
        "the engine must keep the 1 ms pass for {ENGINE_HOT:?} and then wait: first wait {first_wait:?}"
    );
    assert!(log
        .waits
        .iter()
        .all(|(_, timeout)| *timeout == Duration::from_millis(25)));
    let quiet = log
        .passes
        .iter()
        .filter(|at| **at >= Duration::from_millis(2_500) && **at < Duration::from_millis(3_500))
        .count();
    assert!(
        quiet <= 60,
        "a quiet second took {quiet} passes; the waiting engine needs about 40, the 1 ms pass about 1000"
    );
}

#[test]
fn a_packet_from_an_app_ends_the_idle_wait_at_once() {
    let device = Device::new(Some(Duration::from_millis(25)));
    let log = device.log.clone();
    run(
        device,
        Duration::from_millis(3_400),
        Duration::from_millis(3_000),
        |device| {
            device
                .queue
                .lock()
                .unwrap()
                .push_back((Instant::now(), junk()));
        },
    );
    let log = log.lock().unwrap();
    assert!(!log.waits.is_empty(), "the engine never went idle");
    assert_eq!(log.taken.len(), 1);
    assert!(
        log.taken[0] < Duration::from_millis(10),
        "a packet sent while the engine waited sat {:?} before it was read",
        log.taken[0]
    );
}

#[test]
fn a_device_without_an_idle_wait_keeps_the_1ms_pass() {
    let device = Device::new(None);
    let log = device.log.clone();
    run(device, Duration::from_millis(2_600), Duration::ZERO, |_| {});
    let log = log.lock().unwrap();
    assert!(
        log.waits.is_empty(),
        "wait() was called {} times",
        log.waits.len()
    );
    let late = log
        .passes
        .iter()
        .filter(|at| **at >= Duration::from_millis(2_200) && **at < Duration::from_millis(2_500))
        .count();
    assert!(late >= 100, "the 1 ms pass ran only {late} times in 300 ms");
}

#[test]
fn traffic_keeps_the_engine_on_the_1ms_pass() {
    let device = Device::new(Some(Duration::from_millis(25)));
    let log = device.log.clone();
    let queue = device.queue.clone();
    let feeder = thread::spawn(move || {
        for _ in 0..30 {
            queue.lock().unwrap().push_back((Instant::now(), junk()));
            thread::sleep(Duration::from_millis(100));
        }
    });
    run(device, Duration::from_millis(3_000), Duration::ZERO, |_| {});
    feeder.join().unwrap();
    let log = log.lock().unwrap();
    assert!(
        log.waits.is_empty(),
        "a packet every 100 ms is traffic; the engine waited {} times",
        log.waits.len()
    );
}
