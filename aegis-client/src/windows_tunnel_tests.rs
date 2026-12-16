//! Tests of the Windows tunnel device wrapper.
use super::*;
use ip_tunnel::PacketIo;

#[derive(Default)]
struct IdleDevice {
    waits: Vec<Duration>,
}
impl PacketIo for IdleDevice {
    fn receive(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn send(&mut self, _: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
    fn wait_readable(&mut self, timeout: Duration) -> std::io::Result<()> {
        self.waits.push(timeout);
        Ok(())
    }
}

#[test]
fn watched_device_forwards_the_idle_wait_to_the_adapter() {
    let mut device = IdleDevice::default();
    let mut watched = WatchedDevice {
        luid: 7,
        tun: &mut device,
        expiry: None,
        pins: vec![],
        routable_pins: vec![],
        signature: vec![],
        events: Default::default(),
        checked: std::time::Instant::now(),
        pace: Default::default(),
    };
    watched.wait_readable(Duration::from_millis(1)).unwrap();
    assert_eq!(device.waits, vec![Duration::from_millis(1)]);
}

/// x86_64 2026-12-12: an upload pass moved bytes into the bridge and no
/// packet, the next wait ran to the timer tick, the upload held at 0.4 MB/s.
#[test]
fn a_pass_that_moved_bridge_bytes_does_not_wait_for_the_timer() {
    let mut device = IdleDevice::default();
    let mut watched = WatchedDevice {
        luid: 7,
        tun: &mut device,
        expiry: None,
        pins: vec![],
        routable_pins: vec![],
        signature: vec![],
        events: Default::default(),
        checked: std::time::Instant::now(),
        pace: Default::default(),
    };
    watched.wait_readable(Duration::from_millis(1)).unwrap();
    watched.bridge_moved();
    watched.wait_readable(Duration::from_millis(1)).unwrap();
    watched.wait_readable(Duration::from_millis(1)).unwrap();
    assert_eq!(
        device.waits,
        vec![
            Duration::from_millis(1),
            Duration::ZERO,
            Duration::from_millis(1)
        ],
        "only the pass that moved bytes skips the wait"
    );
}

static CROSSING_WALL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn crossing_wall() -> std::time::SystemTime {
    std::time::UNIX_EPOCH
        + Duration::from_secs(CROSSING_WALL.load(std::sync::atomic::Ordering::SeqCst))
}

/// A device whose packet read returns after the certificate's end.
struct CrossingDevice;
impl PacketIo for CrossingDevice {
    fn receive(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        CROSSING_WALL.store(1_900_000_002, std::sync::atomic::Ordering::SeqCst);
        Ok(Some(vec![0x45; 20]))
    }
    fn send(&mut self, _: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
}

/// Audit 32 round 3 (executor): a read that crosses the certificate's end
/// hands the engine zero packets.
#[test]
fn a_packet_read_across_the_certificate_end_never_reaches_the_engine() {
    CROSSING_WALL.store(1_900_000_000, std::sync::atomic::Ordering::SeqCst);
    let expiry =
        aegis_client::session_expiry::SessionExpiry::with_wall_clock(1_900_000_001, crossing_wall);
    let mut device = CrossingDevice;
    let mut watched = WatchedDevice {
        luid: 7,
        tun: &mut device,
        expiry: Some(expiry),
        pins: vec![],
        routable_pins: vec![],
        signature: vec![],
        events: Default::default(),
        checked: std::time::Instant::now(),
        pace: Default::default(),
    };
    assert_eq!(
        watched.receive().unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
}

/// Audit 32 review: the packet engine's device moves no packet at or
/// after the device certificate's end.
#[test]
fn watched_device_moves_no_packet_after_the_certificate_end() {
    let mut device = IdleDevice::default();
    let ended = aegis_client::session_expiry::SessionExpiry::at(5, std::time::SystemTime::now());
    let mut watched = WatchedDevice {
        luid: 7,
        tun: &mut device,
        expiry: Some(ended),
        pins: vec![],
        routable_pins: vec![],
        signature: vec![],
        events: Default::default(),
        checked: std::time::Instant::now(),
        pace: Default::default(),
    };
    assert_eq!(
        watched.receive().unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
    assert_eq!(
        watched.send(&[0u8; 20]).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
}

#[test]
fn relay_pool_keeps_routable_family_and_rejects_unexpected_os_errors() {
    let pins = [
        "192.0.2.7:443".parse().unwrap(),
        "[2001:db8::7]:443".parse().unwrap(),
    ];
    let route = network::Route {
        luid: 7,
        index: 7,
        prefix: Prefix::parse("192.0.2.7/32").unwrap(),
        next_hop: "192.0.2.1".parse().unwrap(),
        scope_id: 0,
        metric: 0,
        owner_generation: 0,
    };
    let available = relay_routes(&pins, |ip| {
        if ip.is_ipv4() {
            Ok(route.clone())
        } else {
            Err(std::io::Error::from_raw_os_error(1168))
        }
    })
    .unwrap();
    assert_eq!(available.len(), 1);
    assert_eq!(available[0].0, pins[0]);
    assert_eq!(
        relay_routes(&pins, |_| Err(std::io::Error::from_raw_os_error(1231)))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NetworkUnreachable
    );
    assert_eq!(
        relay_routes(&pins, |_| Err(std::io::Error::from_raw_os_error(5)))
            .unwrap_err()
            .raw_os_error(),
        Some(5)
    );
}

#[test]
fn a_stop_ends_the_rebuild_pause_early() {
    let wake = crate::windows_rebuild::wake::PathWake::new();
    let stop = AtomicBool::new(true);
    let started = std::time::Instant::now();
    assert!(!wake.pause_blocking(Duration::from_secs(5), &stop));
    assert!(started.elapsed() < Duration::from_millis(200));
    let stop = AtomicBool::new(false);
    let started = std::time::Instant::now();
    assert!(!wake.pause_blocking(Duration::from_millis(120), &stop));
    assert!(started.elapsed() >= Duration::from_millis(120));
}
