//! An upload through the engine on a device whose waits end at a coarse timer
//! tick, as Windows rounds the engine's 1 ms wait to 15.6 ms.
//!
//! Windows x86_64 2026-12-12 (x64-live-16, x64-live-18): tunnel upload 0.6 to
//! 3.5 MB/s against 11 MB/s direct, with the engine waiting about 950 ms of
//! every second. The host here is a second smoltcp stack whose timers are
//! fine; only the engine's device waits by the tick. A wait ends early when
//! the host queues a packet (aegis-tun's readiness event), and a pass that
//! moved packets or bridge bytes is followed by the next pass at once, as
//! the Windows device does.
use super::*;
use crate::relay_runtime_types::{ConnectTarget, UdpPacket};
use aegis_client::packet_engine::services::{EngineEvent, EventSink, RelayWork};
use smoltcp::wire::{IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use std::{
    sync::{atomic::AtomicUsize, Condvar, Mutex},
    thread,
};
use tokio::{io::AsyncReadExt, net::TcpStream, sync::mpsc};

const APP: Ipv4Address = Ipv4Address::new(10, 7, 0, 2);
const GATEWAY: Ipv4Address = Ipv4Address::new(10, 7, 0, 1);
const SITE: Ipv4Address = Ipv4Address::new(203, 0, 113, 7);
const TICK: Duration = Duration::from_micros(15_625);

struct Reader(Arc<AtomicUsize>);
impl EventSink for Reader {
    fn emit(&self, _: &'static str, _: EngineEvent, _: &'static str, _: serde_json::Value) {}
}
impl RelayServices for Reader {
    fn tcp<'a>(
        &'a self,
        mut stream: TcpStream,
        _: &'a RelaySettings,
        _: String,
        _: u16,
    ) -> RelayWork<'a, ()> {
        let read = self.0.clone();
        Box::pin(async move {
            let mut buffer = vec![0u8; 65536];
            while let Ok(n) = stream.read(&mut buffer).await {
                if n == 0 {
                    break;
                }
                read.fetch_add(n, Ordering::SeqCst);
            }
            Ok(())
        })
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

type Queue = Arc<(Mutex<VecDeque<Vec<u8>>>, Condvar)>;

/// The engine's side of the wire.
struct TickDevice {
    to_engine: Queue,
    to_host: Queue,
    moved: bool,
    start: Instant,
    waits: Arc<AtomicUsize>,
    faults: Faults,
    /// Packets to the host held for the next tick (`late_delivery`).
    held: VecDeque<Vec<u8>>,
    next_delivery: Instant,
}

/// What may go wrong in the Windows path, one at a time.
#[derive(Clone, Copy, Debug, Default)]
struct Faults {
    /// The host's packets do not end the engine's wait: only the tick does.
    lost_read_wake: bool,
    /// The engine's packets reach the host only at a tick (the driver's
    /// send worker picks the ring up late).
    late_delivery: bool,
}
impl PacketIo for TickDevice {
    fn receive(&mut self) -> io::Result<Option<Vec<u8>>> {
        let packet = self.to_engine.0.lock().unwrap().pop_front();
        self.moved |= packet.is_some();
        Ok(packet)
    }
    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        if self.faults.late_delivery {
            self.held.push_back(packet.to_vec());
        } else {
            self.to_host.0.lock().unwrap().push_back(packet.to_vec());
            self.to_host.1.notify_one();
        }
        self.moved = true;
        Ok(())
    }
    fn bridge_moved(&mut self) {
        self.moved = true;
    }
    fn wait_readable(&mut self, timeout: Duration) -> io::Result<()> {
        if std::mem::take(&mut self.moved) {
            return Ok(());
        }
        self.waits.fetch_add(1, Ordering::Relaxed);
        // The first tick boundary at or after the asked-for end.
        let ticks = (self.start.elapsed() + timeout)
            .as_nanos()
            .div_ceil(TICK.as_nanos());
        let end = self.start + TICK * ticks as u32;
        let (queue, ready) = &*self.to_engine;
        let mut queue = queue.lock().unwrap();
        while queue.is_empty() || self.faults.lost_read_wake {
            let now = Instant::now();
            if now >= end {
                break;
            }
            queue = ready.wait_timeout(queue, end - now).unwrap().0;
        }
        drop(queue);
        self.deliver();
        Ok(())
    }
}

impl TickDevice {
    /// Hands held packets to the host once a tick has passed since the last
    /// delivery, as a send worker woken only by its own timer would.
    fn deliver(&mut self) {
        if self.held.is_empty() || Instant::now() < self.next_delivery {
            return;
        }
        self.to_host.0.lock().unwrap().extend(self.held.drain(..));
        self.to_host.1.notify_one();
        self.next_delivery = Instant::now() + TICK;
    }
}

/// The host: an app that uploads `size` bytes as fast as the engine lets it.
fn host(to_engine: Queue, to_host: Queue, size: usize, stop: Arc<AtomicBool>) {
    let mut phy = Phy {
        input: VecDeque::new(),
        output: VecDeque::new(),
        mtu: 1280,
    };
    let mut iface = Interface::new(
        Config::new(HardwareAddress::Ip),
        &mut phy,
        SmolInstant::now(),
    );
    iface.update_ip_addrs(|addresses| {
        addresses.push(IpCidr::new(APP.into(), 24)).unwrap();
    });
    iface.routes_mut().add_default_ipv4_route(GATEWAY).unwrap();
    let mut sockets = SocketSet::new(vec![]);
    let socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 64 * 1024]),
        tcp::SocketBuffer::new(vec![0; 256 * 1024]),
    );
    let handle = sockets.add(socket);
    sockets
        .get_mut::<tcp::Socket>(handle)
        .connect(
            iface.context(),
            IpEndpoint::new(IpAddress::Ipv4(SITE), 443),
            35001,
        )
        .unwrap();
    let block = vec![0x5a; 65536];
    let mut sent = 0usize;
    while !stop.load(Ordering::Acquire) {
        phy.input.extend(to_host.0.lock().unwrap().drain(..));
        iface.poll(SmolInstant::now(), &mut phy, &mut sockets);
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        while sent < size && socket.can_send() {
            let n = socket
                .send_slice(&block[..block.len().min(size - sent)])
                .unwrap();
            if n == 0 {
                break;
            }
            sent += n;
        }
        iface.poll(SmolInstant::now(), &mut phy, &mut sockets);
        if !phy.output.is_empty() {
            to_engine.0.lock().unwrap().extend(phy.output.drain(..));
            to_engine.1.notify_one();
        }
        let delay = iface
            .poll_delay(SmolInstant::now(), &sockets)
            .map(Duration::from)
            .unwrap_or(Duration::from_millis(1))
            .min(Duration::from_millis(1));
        let (queue, ready) = &*to_host;
        let queue = queue.lock().unwrap();
        if queue.is_empty() {
            let _ = ready.wait_timeout(queue, delay).unwrap();
        }
    }
}

/// Upload `size` bytes; returns MB/s and the engine's waits per second.
fn upload(size: usize, faults: Faults) -> (f64, f64) {
    let to_engine: Queue = Arc::default();
    let to_host: Queue = Arc::default();
    let read = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let waits = Arc::new(AtomicUsize::new(0));
    let engine = {
        let mut device = TickDevice {
            to_engine: to_engine.clone(),
            to_host: to_host.clone(),
            moved: false,
            start: Instant::now(),
            waits: waits.clone(),
            faults,
            held: VecDeque::new(),
            next_delivery: Instant::now(),
        };
        let (stop, read) = (stop.clone(), read.clone());
        thread::spawn(move || {
            run_ready_with_services(
                &mut device,
                RelaySettings::default(),
                Arc::new(Reader(read)),
                stop,
                16,
                Duration::from_secs(30),
                1280,
                "127.0.0.1:9".parse().unwrap(),
                || {},
            )
        })
    };
    let app = {
        let (to_engine, to_host, stop) = (to_engine.clone(), to_host.clone(), stop.clone());
        thread::spawn(move || host(to_engine, to_host, size, stop))
    };
    // From the first byte at the relay to the last.
    let deadline = Instant::now() + Duration::from_secs(60);
    while read.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "no byte reached the relay");
        thread::sleep(Duration::from_millis(1));
    }
    let (began, waits_before) = (Instant::now(), waits.load(Ordering::Relaxed));
    while read.load(Ordering::SeqCst) < size {
        assert!(
            Instant::now() < deadline,
            "upload stalled at {} of {size} bytes",
            read.load(Ordering::SeqCst)
        );
        thread::sleep(Duration::from_millis(1));
    }
    let took = began.elapsed().as_secs_f64();
    let waited = (waits.load(Ordering::Relaxed) - waits_before) as f64;
    stop.store(true, Ordering::Release);
    app.join().unwrap();
    engine.join().unwrap().unwrap();
    (size as f64 / took / 1e6, waited / took)
}

/// With prompt wakes the tick does not bound an upload; a lost read wake or
/// late delivery to the host each hold it near the 1 MB/s seen on x86_64.
/// Release build on the Apple silicon lab machine: 446 MB/s, 1.9 MB/s and 1.1 MB/s.
#[test]
fn only_a_lost_wake_or_late_delivery_holds_an_upload_to_the_tick() {
    let size = 4 * 1024 * 1024;
    let (clean, _) = upload(size, Faults::default());
    eprintln!("ЗАМЕР без сбоев: {clean:.1} МБ/с");
    assert!(clean > 8.0, "prompt wakes: {clean:.1} MB/s");
    for faults in [
        Faults {
            lost_read_wake: true,
            ..Faults::default()
        },
        Faults {
            late_delivery: true,
            ..Faults::default()
        },
    ] {
        let (rate, waits) = upload(size, faults);
        eprintln!("ЗАМЕР {faults:?}: {rate:.1} МБ/с, ожиданий в секунду {waits:.0}");
        assert!(rate < 4.0, "{faults:?}: {rate:.1} MB/s");
    }
}
