//! Windows system ingress. Privileged setup is completed before SCM readiness;
//! TCP, UDP and DNS use the existing authenticated relay transports.
use crate::{ingress::wide::ip_tunnel, Args};
use aegis_core::{
    aegis_tun_ring,
    tunnel_policy::{Prefix, ANCHOR_V4},
    windows_tunnel::{
        aegis_tun::AegisTun,
        firewall, lifecycle,
        network::{self, NetworkGuard},
    },
    Mode, Settings,
};
use anyhow::Context;
use std::{
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::watch;
/// The service's aegis-tun device, plus the relay-path and gateway checks
/// that interrupt the engine for a rebuild.
struct WatchedDevice<'a, D: ip_tunnel::PacketIo> {
    tun: &'a mut D,
    /// The device certificate's end: no packet moves at or after it
    /// (audit 32 review).
    expiry: Option<aegis_client::session_expiry::SessionExpiry>,
    luid: u64,
    pins: Vec<std::net::SocketAddr>,
    routable_pins: Vec<std::net::SocketAddr>,
    signature: Vec<(u64, String, u32)>,
    checked: std::time::Instant,
}
impl<D: ip_tunnel::PacketIo> WatchedDevice<'_, D> {
    fn ensure_certificate_live(&self) -> std::io::Result<()> {
        if self.expiry.is_some_and(|expiry| !expiry.live()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                crate::device_renewal::CERTIFICATE_EXPIRED,
            ));
        }
        Ok(())
    }
}
impl<D: ip_tunnel::PacketIo> ip_tunnel::PacketIo for WatchedDevice<'_, D> {
    fn receive(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        self.ensure_certificate_live()?;
        if self.checked.elapsed() >= Duration::from_secs(2) {
            self.checked = std::time::Instant::now();
            if network::default_route_signature(self.luid)? != self.signature {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "physical gateway changed",
                ));
            }
        }
        // The read itself is gated too: a read that crosses the
        // certificate's end hands nothing on (audit 32 round 3).
        let packet = match self.expiry {
            Some(expiry) => expiry.admit(|| self.tun.receive())?,
            None => self.tun.receive()?,
        };
        if let Some(destination) = packet
            .as_ref()
            .and_then(|p| crate::ingress::wide::linux_nfqueue::decode_packet(p).ok())
            .map(|p| p.dst())
            .filter(|dst| self.pins.iter().any(|pin| pin.ip() == *dst))
        {
            if !self.routable_pins.iter().any(|pin| pin.ip() == destination) {
                // The configured relay family has no physical route. Never
                // recursively send that dial through the relay packet engine.
                // Its bounded opening failure can use another pool endpoint.
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "relay exclusion needs rebuilding",
            ));
        }
        Ok(packet)
    }
    fn send(&mut self, p: &[u8]) -> std::io::Result<()> {
        self.ensure_certificate_live()?;
        self.tun.send(p)
    }
    /// The engine's one idle wait per iteration. aegis-tun returns as soon as
    /// the host queues a packet; without this the default 1 ms sleep applies.
    fn wait_readable(&mut self, timeout: Duration) -> std::io::Result<()> {
        self.tun.wait_readable(timeout)
    }
}

fn relay_routes(
    pins: &[std::net::SocketAddr],
    mut query: impl FnMut(std::net::IpAddr) -> std::io::Result<network::Route>,
) -> std::io::Result<Vec<(std::net::SocketAddr, network::Route)>> {
    let mut available = Vec::new();
    for pin in pins {
        match query(pin.ip()) {
            Ok(route) => available.push((*pin, route)),
            Err(error) if matches!(error.raw_os_error(), Some(1168 | 1231 | 1232)) => {}
            Err(error) => return Err(error),
        }
    }
    if available.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NetworkUnreachable,
            "no relay has a physical route",
        ));
    }
    Ok(available)
}

async fn wait_stopped(stop: &AtomicBool) {
    while !stop.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub(crate) async fn run(
    cfg: Settings,
    args: &Args,
    mut shutdown: Option<watch::Receiver<bool>>,
    config: &Path,
) -> anyhow::Result<()> {
    let tunnel = cfg
        .windows_tunnel
        .clone()
        .context("Windows tunnel settings missing")?;
    tunnel.validate().map_err(anyhow::Error::msg)?;
    if !matches!(cfg.mode, Mode::Relay) || cfg.ingress.allow_fallback {
        anyhow::bail!("Windows system tunnel requires relay mode without ingress fallback");
    }
    let mut pins = tunnel.relay_pins(&cfg.relay).map_err(anyhow::Error::msg)?;
    let online_bundle = args.device_online_bundle.clone();
    if let Some(bundle) = online_bundle.as_deref() {
        let (profile, _) = crate::device_bundle::online::OnlineProfile::for_runtime(bundle, &cfg)?;
        let authority: std::net::SocketAddr = profile
            .carrier()
            .server
            .parse()
            .context("Windows renewal requires a pinned authority endpoint")?;
        if !pins.contains(&authority) {
            pins.push(authority);
        }
    }
    if !crate::relay::runtime_udp_fallback_ready(&cfg.relay) {
        anyhow::bail!("UDP relay configuration is not executable");
    }
    let journal = lifecycle::journal_path(config);
    if args.ingress_preflight {
        // Report the ring ABI without opening the device or changing networking.
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "backend": "aegis_tun",
                "abi_version": aegis_tun_ring::ABI_VERSION,
                "scope": if tunnel.include_routes.is_empty() { "full" } else { "split" },
                "tcp": true,
                "udp": true,
                "dns": "relay_fake_ip",
                "kill_switch": tunnel.kill_switch,
                "driver_loaded": false,
                "network_mutated": false
            })
        );
        return Ok(());
    }
    let probe = args.ingress_startup_probe;
    let service = args.windows_service;
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = stop.clone();
    struct Stop(Arc<AtomicBool>);
    impl Drop for Stop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    let _cancel = Stop(stop.clone());
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let runtime = tokio::runtime::Handle::current();
    let mut worker = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let _exclusive = lifecycle::Exclusive::acquire()?;
        let mut ready_tx = Some(ready_tx);
        loop {
            if thread_stop.load(Ordering::Acquire) {
                return Ok(());
            }
            lifecycle::recover_routes(&journal)
                .context("recover previous owned routes")?
                .log_left_in_place("previous session");
            // Hold the thread-owned machine mutex throughout issuance and
            // capture. Arm only the executable's exact relay/authority tuples
            // before opening an online control connection; no adapter permit.
            if online_bundle.is_some() && !probe {
                firewall::protect_control(&std::env::current_exe()?, &pins)
                    .context("protect certificate recovery control path")?;
            }
            let supervisor = if probe {
                None
            } else {
                let initialized = runtime.block_on(async {
                    tokio::select! {
                        result = crate::device_renewal::Supervisor::start_in_session(online_bundle.as_deref(), &cfg) => result.map(Some),
                        _ = wait_stopped(&thread_stop) => Ok(None),
                    }
                })?;
                let Some(supervisor) = initialized else {
                    return Ok(());
                };
                Some(supervisor)
            };
            // A probe deliberately exercises only adapter creation and interface
            // configuration, never default routes or machine-wide firewall policy.
            let mut tun = AegisTun::open(&tunnel.adapter_name, tunnel.mtu)
                .context("open aegis-tun adapter")?;
            let mut network =
                NetworkGuard::configure(tun.luid, tunnel.mtu, !probe && tunnel.configure_dns)
                    .context("configure tunnel interface")?;
            if probe {
                println!(
                    "{}",
                    serde_json::json!({"ok":true,"backend":"aegis_tun","adapter_created":true,"default_routes_changed":false})
                );
                return Ok(());
            }
            let mut intended = vec![];
            let available = relay_routes(&pins, network::native_route)
                .context("snapshot relay native routes")?;
            let routable_pins = available.iter().map(|(pin, _)| *pin).collect();
            for (_, route) in available {
                if !route.exists()?
                    && !intended
                        .iter()
                        .any(|r: &network::Route| r.prefix == route.prefix)
                {
                    intended.push(route);
                }
            }
            // DNS and synthetic addresses must also be captured in an explicit
            // split profile. The pool excludes the adapter's own subnet.
            let mut routes = tunnel.routes().map_err(anyhow::Error::msg)?;
            for value in ["198.18.0.0/16".to_string(), format!("{ANCHOR_V4}/32")] {
                let prefix = Prefix::parse(&value).map_err(anyhow::Error::msg)?;
                if !routes
                    .iter()
                    .any(|p| p.contains(prefix.address) && p.length <= prefix.length)
                {
                    routes.push(prefix);
                }
            }
            for prefix in routes {
                let next_hop = if prefix.address.is_ipv4() {
                    "0.0.0.0"
                } else {
                    "::"
                }
                .parse()?;
                let route = network::Route {
                    luid: tun.luid,
                    index: network.index,
                    prefix,
                    next_hop,
                    scope_id: 0,
                    metric: 0,
                    owner_generation: 0,
                };
                if route.exists()? {
                    anyhow::bail!("capture route already exists; refusing to adopt it");
                }
                intended.push(route);
            }
            lifecycle::prepare(&journal)?;
            network.handoff_cleanup_to_journal();
            // Protection persists on setup failure, normal service stop and crash.
            // Explicit winctl tunnel disconnect restores unprotected networking.
            let protection = if tunnel.kill_switch {
                Some(
                    firewall::install(tun.luid, &std::env::current_exe()?, &pins, None)
                        .context("install persistent kill switch and live interface permit")?,
                )
            } else {
                None
            };
            for route in intended {
                // The durable pending record carries this preparation's owner.
                // Recovery deletes the row only when that stamp is still live.
                let owned = lifecycle::begin_route(&journal, route)
                    .context("record pending tunnel route")?;
                network.add(owned).context("install owned tunnel route")?;
                lifecycle::commit_route(&journal).context("commit owned tunnel route")?;
            }
            let signature = network::default_route_signature(tun.luid)?;
            if let Some(supervisor) = &supervisor {
                let confirmed = runtime.block_on(async {
                    tokio::select! {
                        result = supervisor.confirm_before_ready() => result.map(|()| true),
                        _ = wait_stopped(&thread_stop) => Ok(false),
                    }
                })?;
                if !confirmed {
                    return Ok(());
                }
            }
            // The supervisor renews inside the session through the protected
            // control tuple (audit 32); a failed renewal keeps the still-valid
            // certificate. Expiry, a completed renewal or an invalid identity
            // asks this worker to stop: the next SCM startup adopts or refuses
            // it after owned routes recover, with the persistent block in force.
            let renewal_failure = Arc::new(std::sync::Mutex::new(None));
            struct Monitor(Option<tokio::task::JoinHandle<()>>);
            impl Drop for Monitor {
                fn drop(&mut self) {
                    if let Some(task) = self.0.take() {
                        task.abort();
                    }
                }
            }
            let expiry = supervisor
                .as_ref()
                .and_then(|supervisor| supervisor.expiry());
            let _monitor = Monitor(supervisor.map(|mut supervisor| {
                let reason = renewal_failure.clone();
                let stopped = thread_stop.clone();
                runtime.spawn(async move {
                    let failure = supervisor.failure().await;
                    if let Ok(mut reason) = reason.lock() {
                        *reason = Some(failure);
                    }
                    stopped.store(true, Ordering::Release);
                })
            }));
            let result = ip_tunnel::run_ready(
                &mut WatchedDevice {
                    luid: tun.luid,
                    tun: &mut tun,
                    expiry,
                    pins: pins.clone(),
                    routable_pins,
                    signature,
                    checked: std::time::Instant::now(),
                },
                cfg.relay.clone(),
                thread_stop.clone(),
                tunnel.max_flows,
                Duration::from_secs(tunnel.idle_timeout_secs),
                tunnel.mtu as usize,
                tunnel.dns_upstream,
                || {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(());
                    }
                },
            );
            // Remove the dynamic exception before routes or adapter identity
            // can disappear or be reused, retaining the persistent block.
            drop(protection);
            lifecycle::recover_routes(&journal)
                .context("remove journal-owned tunnel routes")?
                .log_left_in_place("tunnel stop");
            network.routes.clear();
            if let Some(reason) = *renewal_failure
                .lock()
                .map_err(|_| anyhow::anyhow!("renewal monitor lock failed"))?
            {
                return Err(crate::device_renewal::session_stop_error(reason));
            }
            // The packet engine itself stopped at the certificate's end.
            if expiry.is_some_and(|expiry| !expiry.live()) {
                return Err(crate::device_renewal::session_stop_error(
                    crate::device_renewal::CERTIFICATE_EXPIRED,
                ));
            }
            if result
                .as_ref()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::Interrupted)
            {
                drop(network);
                drop(tun);
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
            let stats = result.context("system tunnel packet engine")?;
            tracing::info!(
                packets_received = stats.packets_received,
                packets_sent = stats.packets_sent,
                packets_dropped = stats.packets_dropped,
                "Windows system tunnel stopped"
            );
            return Ok(());
        }
    });
    if probe {
        return worker.await?;
    }
    let signal = async {
        if let Some(receiver) = shutdown.as_mut() {
            while !*receiver.borrow() {
                if receiver.changed().await.is_err() {
                    break;
                }
            }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
    };
    let mut stdin = crate::spawn_stdin_eof_shutdown(args.exit_on_stdin_eof);
    let eof = async {
        if let Some(receiver) = stdin.as_mut() {
            while !*receiver.borrow() {
                if receiver.changed().await.is_err() {
                    break;
                }
            }
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(signal);
    tokio::pin!(eof);
    tokio::select! {
        ready=ready_rx => { if ready.is_err() { return worker.await?; } },
        result=&mut worker => return result?,
        _=&mut signal => { stop.store(true,Ordering::Release); return worker.await?; },
        _=&mut eof => { stop.store(true,Ordering::Release); return worker.await?; },
    }
    if service {
        crate::windows_service::ready();
    }
    tokio::select! {result=&mut worker=>return result?,_=&mut signal=>{stop.store(true,Ordering::Release);},_=&mut eof=>{stop.store(true,Ordering::Release);}}
    worker.await?
}

#[cfg(test)]
mod tests {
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
            checked: std::time::Instant::now(),
        };
        watched.wait_readable(Duration::from_millis(1)).unwrap();
        assert_eq!(device.waits, vec![Duration::from_millis(1)]);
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

    /// Audit 32 round 3 (reviewer_a): a read that crosses the certificate's end
    /// hands the engine zero packets.
    #[test]
    fn a_packet_read_across_the_certificate_end_never_reaches_the_engine() {
        CROSSING_WALL.store(1_900_000_000, std::sync::atomic::Ordering::SeqCst);
        let expiry = aegis_client::session_expiry::SessionExpiry::with_wall_clock(
            1_900_000_001,
            crossing_wall,
        );
        let mut device = CrossingDevice;
        let mut watched = WatchedDevice {
            luid: 7,
            tun: &mut device,
            expiry: Some(expiry),
            pins: vec![],
            routable_pins: vec![],
            signature: vec![],
            checked: std::time::Instant::now(),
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
        let ended =
            aegis_client::session_expiry::SessionExpiry::at(5, std::time::SystemTime::now());
        let mut watched = WatchedDevice {
            luid: 7,
            tun: &mut device,
            expiry: Some(ended),
            pins: vec![],
            routable_pins: vec![],
            signature: vec![],
            checked: std::time::Instant::now(),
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
}
