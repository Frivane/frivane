//! Windows system ingress. Privileged setup is completed before SCM readiness;
//! TCP, UDP and DNS use the existing authenticated relay transports.
use crate::{ingress::wide::ip_tunnel, Args};
use aegis_core::{
    aegis_tun_ring,
    tunnel_policy::{Prefix, TunnelAdapter, ANCHOR_V4},
    windows_tunnel::{
        device::TunDevice,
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
    events: crate::windows_path_events::PathEvents,
    pace: crate::windows_pace::EnginePace,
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
        if self.checked.elapsed() >= PATH_CHECK {
            self.checked = std::time::Instant::now();
            // A failed read of the routes is a network in change too.
            let now = crate::windows_path_change::path_signature(self.luid, &self.routable_pins)
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "network routes unreadable",
                    )
                })?;
            if now != self.signature
                && crate::windows_path_change::carrier_already_on(
                    &self.signature,
                    &now,
                    crate::carrier_interface::live_source(),
                )
            {
                // A relay route caught up with the carrier already dialled
                // from it: nothing moved.
                self.events.note(format_args!(
                    "caught up old={:?} new={:?}",
                    self.signature, now
                ));
                self.signature = now;
            } else if now != self.signature {
                aegis_client::carrier_session::note_path_changed();
                self.events.note(format_args!(
                    "change old={:?} new={:?} states={}",
                    self.signature,
                    now,
                    crate::windows_path_change::source_states(&self.routable_pins)
                ));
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
        if packet.is_some() {
            self.pace.received();
        }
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
        let sent = self.tun.send(p);
        self.pace.sent(sent.is_ok());
        sent
    }
    /// The engine's one wait per iteration. aegis-tun returns as soon as the
    /// host queues a packet or a relay bridge has data, room or an end.
    fn wait_readable(&mut self, timeout: Duration) -> std::io::Result<()> {
        // After a pass that moved packets the next follows at once.
        let timeout = if self.pace.pass_moved() {
            Duration::ZERO
        } else {
            timeout
        };
        let bridges = self
            .pace
            .waits_on_bridges()
            .then(aegis_core::windows_tunnel::bridge_wake::event)
            .flatten();
        let began = self.pace.wait_begins();
        let waited = self.tun.wait_readable_or(timeout, bridges);
        self.pace.wait_ended(began, matches!(waited, Ok(true)));
        waited.map(drop)
    }
    fn bridge_moved(&mut self) {
        self.pace.bridged();
    }
    fn bridge_full(&mut self) {
        self.pace.bridge_full();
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

/// How often the engine compares the physical path with the one it built.
const PATH_CHECK: Duration = Duration::from_millis(500);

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
    let events = crate::windows_path_events::PathEvents::beside(journal.parent());
    crate::windows_path_events::install(&events);
    let exe_dir = std::env::current_exe()?
        .parent()
        .context("executable directory")?
        .to_path_buf();
    let adapter = tunnel.adapter().map_err(anyhow::Error::msg)?;
    if args.ingress_preflight {
        // Check the adapter the kit brings without loading a driver or
        // changing networking: Wintun's pinned DLL, or aegis-tun's ring ABI.
        let backend = match adapter {
            TunnelAdapter::Wintun => {
                aegis_core::windows_tunnel::wintun::verify(
                    &exe_dir.join(aegis_core::tunnel_policy::WINTUN_DRIVER),
                )
                .context("Wintun DLL integrity")?;
                "wintun"
            }
            TunnelAdapter::AegisTun => "aegis_tun",
        };
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "backend": backend,
                "driver_integrity": adapter == TunnelAdapter::Wintun,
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
        let reason_pins = pins.clone();
        let wake_pins = pins.clone();
        let explain = move |error: anyhow::Error| {
            let routed = relay_routes(&reason_pins, network::native_route).is_ok();
            if let Some(link) = crate::windows_link::startup_reason(&error, routed) {
                crate::windows_link::record::failed(link);
                crate::windows_service::stage(link.exit_stage());
            }
            error
        };
        // A network change rebuilds the tunnel in this process: see
        // `windows_rebuild` for what is retried and what ends the session.
        use crate::windows_rebuild::Next;
        // What this process armed last: a rebuild keeps an unchanged policy
        // (`aegis_core::windows_tunnel_rearm`, review 0354).
        let mut armed_last = None;
        let attempt = || -> anyhow::Result<Next> {
            if thread_stop.load(Ordering::Acquire) {
                return Ok(Next::Done);
            }
            // Arm before recovery and adapter setup, including offline profiles.
            // A missing driver or refused journal must leave the network blocked.
            // Startup probes deliberately never change machine-wide protection.
            if tunnel.kill_switch && !probe {
                let armed = firewall::protect_control_unless_armed(
                    &std::env::current_exe()?,
                    &pins,
                    &mut armed_last,
                );
                events.note_wfp_transactions(&aegis_core::windows_tunnel_filter_timing::LOG);
                armed.context("protect tunnel startup and certificate recovery")?;
            }
            lifecycle::recover_routes(&journal)
                .context("recover previous owned routes")?
                .log_left_in_place("previous session");
            let supervisor = if probe {
                None
            } else {
                let initialized = runtime
                    .block_on(async {
                        let start = async {
                            // The network is closed already; only the question waits.
                            let pause = crate::windows_link::record::pause_left();
                            if !pause.is_zero() {
                                tokio::time::sleep(pause).await;
                            }
                            crate::device_renewal::Supervisor::start_in_session(
                                online_bundle.as_deref(),
                                &cfg,
                            )
                            .await
                        };
                        tokio::select! {
                            result = start => result.map(Some),
                            _ = wait_stopped(&thread_stop) => Ok(None),
                        }
                    })
                    .map_err(&explain)?;
                let Some(supervisor) = initialized else {
                    return Ok(Next::Done);
                };
                Some(supervisor)
            };
            // A probe deliberately exercises only adapter creation and interface
            // configuration, never default routes or machine-wide firewall policy.
            let mut tun = TunDevice::open(&tunnel, &exe_dir).with_context(|| match adapter {
                TunnelAdapter::Wintun => "open the Wintun adapter",
                TunnelAdapter::AegisTun => {
                    "open the aegis-tun adapter (the own driver loads only in Windows test mode)"
                }
            })?;
            let mut network =
                NetworkGuard::configure(tun.luid(), tunnel.mtu, !probe && tunnel.configure_dns)
                    .context("configure tunnel interface")?;
            if probe {
                println!(
                    "{}",
                    serde_json::json!({"ok":true,"backend":tun.backend(),"adapter_created":true,"default_routes_changed":false})
                );
                return Ok(Next::Done);
            }
            let mut intended = vec![];
            let available = relay_routes(&pins, network::native_route)
                .context("snapshot relay native routes")
                .map_err(&explain)?;
            let routable_pins: Vec<std::net::SocketAddr> =
                available.iter().map(|(pin, _)| *pin).collect();
            crate::carrier_interface::set(crate::carrier_interface::from_routes(
                available.iter().map(|(pin, route)| (*pin, route.index)),
            ));
            crate::carrier_interface::watch_relays(&pins);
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
                    luid: tun.luid(),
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
            // This attempt armed or kept the persistent filters for these pins
            // above (protect_control_unless_armed; a probe has returned already):
            // only the live interface permit is added here.
            let protection = if tunnel.kill_switch {
                let installed = firewall::permit_armed(tun.luid());
                events.note_wfp_transactions(&aegis_core::windows_tunnel_filter_timing::LOG);
                Some(
                    installed
                        .context("add the live interface permit over the armed kill switch")?,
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
            let signature = crate::windows_path_change::path_signature(tun.luid(), &routable_pins)?;
            if let Some(supervisor) = &supervisor {
                let confirmed = runtime
                    .block_on(async {
                        tokio::select! {
                            result = supervisor.confirm_before_ready() => result.map(|()| true),
                            _ = wait_stopped(&thread_stop) => Ok(false),
                        }
                    })
                    .map_err(&explain)?;
                if !confirmed {
                    return Ok(Next::Done);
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
            let _panel = Monitor(Some(runtime.spawn(crate::windows_link::panel::serve(
                cfg.relay.clone(),
                tun.luid(),
            ))));
            let watch = crate::windows_link::Watch::confirmed();
            let question = supervisor
                .as_ref()
                .and_then(|supervisor| supervisor.relay_question());
            // Without an enrolled profile nobody can ask the relay; then the
            // service publishes no state and the window claims none.
            let _watcher = Monitor(question.map(|(relay, expected)| {
                let watch = watch.clone();
                runtime.spawn(async move {
                    watch
                        .run(
                            || async {
                                crate::relay::policy_ack(&relay, &expected).await.map(drop)
                            },
                            crate::windows_link::record::publish,
                        )
                        .await;
                })
            }));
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
            crate::windows_rebuild::wake::global().disarm();
            events.note(format_args!(
                "ready signature={signature:?} states={}",
                crate::windows_path_change::source_states(&routable_pins)
            ));
            let result = aegis_client::packet_engine::run_ready_with_services(
                &mut WatchedDevice {
                    luid: tun.luid(),
                    tun: &mut tun,
                    expiry,
                    pins: pins.clone(),
                    routable_pins,
                    signature,
                    checked: std::time::Instant::now(),
                    events: events.clone(),
                    pace: Default::default(),
                },
                cfg.relay.clone(),
                Arc::new(crate::windows_link::WatchedRelay(watch)),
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
                return Ok(Next::Fatal(explain(
                    crate::device_renewal::session_stop_error(reason),
                )));
            }
            // The packet engine itself stopped at the certificate's end.
            if expiry.is_some_and(|expiry| !expiry.live()) {
                return Ok(Next::Fatal(explain(
                    crate::device_renewal::session_stop_error(
                        crate::device_renewal::CERTIFICATE_EXPIRED,
                    ),
                )));
            }
            if result
                .as_ref()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::Interrupted)
            {
                drop(network);
                drop(tun);
                return Ok(Next::Rebuild);
            }
            let stats = result.context("system tunnel packet engine")?;
            tracing::info!(
                packets_received = stats.packets_received,
                packets_sent = stats.packets_sent,
                packets_dropped = stats.packets_dropped,
                "Windows system tunnel stopped"
            );
            Ok(Next::Done)
        };
        let wake = crate::windows_rebuild::wake::global();
        crate::windows_rebuild::run(
            attempt,
            || {
                // Old carriers hold sockets of the old path: end them now.
                let retired = runtime.block_on(crate::relay::retire_outer_connections());
                tracing::info!(retired, "network changed; rebuilding the tunnel");
                // Rests that the failed dials of the old path started say
                // nothing about the carriers on this network.
                let lifted = crate::relay::carrier_path_changed();
                events.note(format_args!("rebuild retired={retired} lifted={lifted}"));
                // Until the tunnel is up again a wait ends once a relay's
                // path moves (review i10).
                crate::windows_rebuild::wake::watch_changes();
                let pins = wake_pins.clone();
                wake.arm(Arc::new(move || {
                    crate::windows_path_change::relay_paths(&pins)
                }));
            },
            // The error may name a destination: the tracing line says only
            // that it waits; the opt-in path record keeps the reason.
            |error, retry| {
                events.note(format_args!(
                    "wait retry_ms={} error={error:#}",
                    retry.as_millis()
                ));
                tracing::warn!(
                    retry_ms = retry.as_millis() as u64,
                    "tunnel rebuild waits for the network"
                );
            },
            |pause| {
                if wake.pause_blocking(pause, &thread_stop) {
                    events.note(format_args!("woken pause_ms={}", pause.as_millis()));
                }
            },
        )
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
#[path = "windows_tunnel_tests.rs"]
mod tests;
