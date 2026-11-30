use super::*;
use aegis_core::{RelaySettings, TunnelTransportFamily};
use aegis_server::config::{ServerConfig, TargetPolicyConfig, TargetPolicyProfile};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

// Sole paired diagnostic seam. No production clock or deadline is changed.
const IDLE_CLOCK_AUTO_ADVANCE_HOLD: bool = true;

#[derive(Default)]
struct IdleClockState {
    phase: &'static str,
    started: bool,
    resumed: bool,
    expected_ns: u128,
    observed_ns: u128,
    drift: bool,
    manual_jump_in_progress: bool,
    manual_jump_interrupted: bool,
    observations: usize,
    first_generation: Option<u64>,
    first_generation_preserved: bool,
    replacement_proven: bool,
}
#[derive(Default)]
struct IdleClockProbe(std::sync::Mutex<IdleClockState>);
impl IdleClockProbe {
    fn state(&self) -> std::sync::MutexGuard<'_, IdleClockState> {
        self.0.lock().unwrap_or_else(|error| error.into_inner())
    }
    fn phase(&self, phase: &'static str) {
        self.state().phase = phase;
    }
    fn begin_manual_jump(&self, phase: &'static str) {
        let mut state = self.state();
        assert!(
            !state.manual_jump_in_progress,
            "nested manual idle clock jump"
        );
        state.phase = phase;
        state.manual_jump_in_progress = true;
    }
    fn observe(&self, phase: &'static str, origin: Instant, expected: Duration) {
        let mut state = self.state();
        state.phase = phase;
        state.manual_jump_in_progress = false;
        state.expected_ns = expected.as_nanos();
        state.observed_ns = origin.elapsed().as_nanos();
        state.drift |= state.observed_ns != state.expected_ns;
        state.observations += 1;
        assert_eq!(
            state.observed_ns, state.expected_ns,
            "idle fixture clock advanced outside its original manual jumps"
        );
    }
    fn first(&self, association: &AssociationProbe) {
        let source = association.state();
        let first = &source.slots[0];
        assert!(first.live && first.admissions == 1 && first.generation.is_some());
        self.state().first_generation = first.generation;
    }
    fn preserved(&self, association: &AssociationProbe) {
        let source = association.state();
        let first = &source.slots[0];
        let mut state = self.state();
        assert!(first.live && first.admissions == 1 && first.generation == state.first_generation);
        state.first_generation_preserved = true;
    }
    fn replaced(&self, association: &AssociationProbe) {
        let source = association.state();
        let first = &source.slots[0];
        let mut state = self.state();
        assert!(first.live && first.admissions == 2 && first.generation != state.first_generation);
        state.replacement_proven = true;
    }
    fn report(&self, wall_complete: bool, cleanup: bool, hold_joined: bool, hold_released: bool) {
        let state = self.state();
        eprintln!("masque_idle_clock_phase phase={} expected_ns={} observed_ns={} clock_drift={} manual_jump_in_progress={} manual_jump_interrupted={} observations={} started={} resumed={} first_generation_preserved={} replacement_proven={} wall_complete={} clock_hold={} hold_joined={} hold_released={} cleanup_confirmed={}",
            state.phase, state.expected_ns, state.observed_ns, state.drift,
            state.manual_jump_in_progress, state.manual_jump_interrupted, state.observations,
            state.started, state.resumed, state.first_generation_preserved, state.replacement_proven,
            wall_complete, IDLE_CLOCK_AUTO_ADVANCE_HOLD, hold_joined, hold_released, cleanup);
    }
}

// Locked Tokio1.53.2 schedules a current-thread blocking owner with
// auto-advance inhibited. Its channel wait ends at the ORIGINAL native cutoff,
// not a fresh timeout. The exterior parent always releases and awaits it.
struct IdleClockHold {
    stop: Option<std::sync::mpsc::Sender<()>>,
    owner: OwnedJoin<bool>,
}
impl IdleClockHold {
    fn new(end: std::time::Instant) -> Self {
        let (stop, stopped) = std::sync::mpsc::channel();
        let handle = tokio::task::spawn_blocking(move || {
            stopped
                .recv_timeout(end.saturating_duration_since(std::time::Instant::now()))
                .is_ok()
        });
        Self {
            stop: Some(stop),
            owner: OwnedJoin {
                handle,
                joined: false,
            },
        }
    }
    fn release(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}
impl Drop for IdleClockHold {
    fn drop(&mut self) {
        // Disconnect wakes a running receive. OwnedJoin requests cancellation
        // of a still-queued task; Drop does not claim a joined blocking owner.
        self.stop.take();
    }
}

struct PausedClock {
    origin: Instant,
    probe: std::sync::Arc<IdleClockProbe>,
}
impl PausedClock {
    fn new(probe: std::sync::Arc<IdleClockProbe>) -> Self {
        tokio::time::pause();
        probe.state().started = true;
        Self {
            origin: Instant::now(),
            probe,
        }
    }
}
impl Drop for PausedClock {
    fn drop(&mut self) {
        // Capture unexpected auto-advance even when an original real I/O await
        // stalls and the native watchdog aborts this body before the next check.
        {
            let mut state = self.probe.state();
            state.observed_ns = self.origin.elapsed().as_nanos();
            if state.manual_jump_in_progress {
                // Abortion between the original advance/yield and its observation
                // is an interrupted intentional jump, not auto-advance evidence.
                state.manual_jump_interrupted = true;
            } else {
                state.drift |= state.observed_ns != state.expected_ns;
            }
        }
        tokio::time::resume();
        self.probe.state().resumed = true;
    }
}

// Same original20s native watchdog, with explicit exterior custody on failures.
// Only the final cleanup has a distinct500ms allowance. Its Tokio clock is
// restored by the body's PausedClock Drop before any cleanup timer is created.
async fn wall_bounded<F>(
    future: F,
    custody: std::sync::Arc<CaseCustody>,
    association_probe: std::sync::Arc<AssociationProbe>,
    clock_probe: std::sync::Arc<IdleClockProbe>,
    end: std::time::Instant,
    mut hold: Option<IdleClockHold>,
) where
    F: std::future::Future<Output = Fixture> + Send + 'static,
{
    let mut body = OwnedJoin {
        handle: tokio::spawn(future),
        joined: false,
    };
    let abort = body.handle.abort_handle();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let watchdog = std::thread::spawn(move || {
        if done_rx
            .recv_timeout(end.saturating_duration_since(std::time::Instant::now()))
            .is_err()
        {
            abort.abort();
            false
        } else {
            true
        }
    });
    let result = (&mut body.handle).await;
    body.joined = true;
    let _ = done_tx.send(());
    let wall_complete = watchdog.join().unwrap_or(false);
    let body_success = result.is_ok();
    let _fixture = result.ok();
    let clock_restored = {
        let state = clock_probe.state();
        !state.started || state.resumed
    };
    let mut children = custody.take();
    let mut association_success = false;
    if body_success && wall_complete && clock_restored {
        if let Some(child) = children
            .iter_mut()
            .find(|child| child.kind == ChildKind::Association)
        {
            let original_remaining = end.saturating_duration_since(std::time::Instant::now());
            let join_end = Instant::now() + original_remaining;
            let result = tokio::time::timeout_at(join_end, &mut child.owner.handle).await;
            child.owner.joined = result.is_ok();
            association_success = matches!(result, Ok(Ok(Ok(()))));
        }
    }
    if let Some(hold) = &mut hold {
        hold.release();
    }
    let cleanup_end = Instant::now() + Duration::from_millis(500);
    // A failed body drops its real control peer. Give the original association
    // time to join its target JoinSet, always within this fixed cleanup cutoff.
    for child in &mut children {
        if child.kind == ChildKind::Association && !child.owner.joined {
            child.owner.joined = tokio::time::timeout_at(cleanup_end, &mut child.owner.handle)
                .await
                .is_ok();
        }
    }
    for child in &children {
        if !child.owner.joined {
            child.owner.handle.abort();
        }
    }
    for child in &mut children {
        if !child.owner.joined {
            child.owner.joined = tokio::time::timeout_at(cleanup_end, &mut child.owner.handle)
                .await
                .is_ok();
        }
    }
    let (hold_joined, hold_released) = match &mut hold {
        Some(hold) => {
            let result = tokio::time::timeout_at(cleanup_end, &mut hold.owner.handle).await;
            hold.owner.joined = result.is_ok();
            (hold.owner.joined, matches!(result, Ok(Ok(true))))
        }
        None => (true, true),
    };
    let association_present = children
        .iter()
        .any(|child| child.kind == ChildKind::Association);
    let descendant_join = !association_present || association_probe.state().shutdown_joined;
    let cleanup = body.joined
        && clock_restored
        && children.iter().all(|child| child.owner.joined)
        && descendant_join
        && hold_joined;
    clock_probe.report(wall_complete, cleanup, hold_joined, hold_released);
    assert!(
        cleanup,
        "INVALID: idle fixture clock/task cleanup unconfirmed within separate500ms allowance"
    );
    assert!(
        wall_complete
            && body_success
            && association_success
            && children.len() == 2
            && hold_released,
        "bounded original authenticated idle/reopen fixture failed"
    );
    let state = clock_probe.state();
    assert!(
        !state.drift && state.first_generation_preserved && state.replacement_proven,
        "idle/reopen fixture lacked original clock and generation validity"
    );
}

struct Fixture {
    _dir: tempfile::TempDir,
    settings: RelaySettings,
    server: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(server) = &self.server {
            server.abort();
        }
    }
}

impl Fixture {
    async fn start() -> Self {
        Self::start_with_custody(None).await
    }

    async fn start_with_custody(custody: Option<&CaseCustody>) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        #[cfg(not(windows))]
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
        #[cfg(windows)]
        aegis_core::windows_file::write_private_new(
            &key_path,
            cert.key_pair.serialize_pem().as_bytes(),
            false,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let udp_socket = super::super::test_udp::bind();
        let udp_bound = udp_socket.local_addr().unwrap();
        let udp = udp_bound;
        let mut config = ServerConfig {
            research: None,
            listen: "127.0.0.1:0".into(),
            cert: cert_path.clone(),
            key: key_path,
            auth_token: "a22a0b4c4bcf6b5850b02bab7c02a24046df90886085389fc8350f2d311ba32b".into(),
            target_policy: TargetPolicyConfig {
                profile: TargetPolicyProfile::FullVpnEgress,
                allow_local_network: true,
                blocked_addresses: Vec::new(),
                allowed_ports: Vec::new(),
            },
            legacy_auth_tokens: Vec::new(),
            process_alias: None,
            logging: Default::default(),
            fallback: "close".into(),
            limits: Default::default(),
            rate_limit: Default::default(),
            transport: Default::default(),
            bundle_endpoint: Default::default(),
        };
        config.transport.quic_listen = Some(udp_bound.to_string());
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let future = async move {
            let (udp_socket, ipv6_guard) = udp_socket.into_parts();
            let _ipv6_guard = ipv6_guard;
            aegis_server::run_server_with_udp_socket_and_shutdown(
                config,
                udp_socket,
                ready_tx,
                std::future::pending(),
            )
            .await
        };
        // Register the server with the exterior parent before awaiting readiness.
        // The ordinary fixtures retain their previous local owner and Drop abort.
        let server = match custody {
            Some(custody) => {
                custody.spawn(ChildKind::Server, future);
                None
            }
            None => Some(tokio::spawn(future)),
        };
        let tcp = tokio::time::timeout(Duration::from_secs(10), ready_rx)
            .await
            .unwrap()
            .unwrap();
        Self {
            _dir: dir,
            settings: RelaySettings {
                server: tcp.to_string(),
                server_name: "localhost".into(),
                auth_token: "a22a0b4c4bcf6b5850b02bab7c02a24046df90886085389fc8350f2d311ba32b"
                    .into(),
                ca_cert: Some(cert_path),
                masque_trust_mode: aegis_core::MasqueTrustMode::ConfiguredCaOnly,
                transport_priority: vec![TunnelTransportFamily::GrpcStream],
                udp_transport_priority: Some(vec![TunnelTransportFamily::MasqueDerived]),
                masque_server: Some(udp.to_string()),
                connect_timeout_ms: 1500,
                ..Default::default()
            },
            server,
        }
    }
}

// Per-association test observations. Targets remain in memory; diagnostics print
// only static phases and bounded counts. This does not admit or retry a packet.
#[derive(Default)]
struct ProbeSlot {
    target: Option<ConnectTarget>,
    generation: Option<u64>,
    admissions: usize,
    live: bool,
    delivered: bool,
}

// Bounded test-only observations. Never retain payload, peer or error text.
#[derive(Default)]
struct OriginalCaseObservation {
    deadline: Option<Instant>,
    wall_origin: Option<std::time::Instant>,
    absence_started: bool,
    remaining_ns_at_absence: Option<u128>,
    wall_elapsed_ns_at_absence: Option<u128>,
    absence_result: Option<&'static str>,
    absence_datagram_bytes: usize,
    absence_io_error_kind: Option<&'static str>,
    absence_os_error: Option<i32>,
    body_result: Option<&'static str>,
    association_result: Option<&'static str>,
}

struct ProbeState {
    slots: [ProbeSlot; 129],
    phase: &'static str,
    sent: usize,
    maximum_live: usize,
    refused_slot: Option<usize>,
    refused_live: usize,
    refused_full_original_map: bool,
    cap_first_generation: Option<u64>,
    refusal_count: usize,
    existing_first_queued: usize,
    unexpected: bool,
    validity_complete: bool,
    control_closed: bool,
    shutdown_joined: bool,
    malformed: usize,
    source_rejected_before_latch: usize,
    source_rejected_after_latch: usize,
    zero_declaration_latches: usize,
    original: OriginalCaseObservation,
    stale_drops: Vec<StaleDrop>,
    queue_full_drops: usize,
    max_queued_at_full: usize,
    workers_joined: Option<super::super::association_workers::WorkerJoinReport>,
}

/// A tagged downlink the live dispatcher refused.
#[derive(Clone, Debug)]
struct StaleDrop {
    target: ConnectTarget,
    stale_generation: u64,
    current_generation: Option<u64>,
    activity_unchanged: bool,
}

type FlowOverride = Arc<dyn Fn(&ConnectTarget, u64) -> AssociateFlowRunner + Send + Sync>;

/// Test-only dispatcher configuration: injected target flows run inside the
/// production per-target runner; shorter idle/sweep periods use real time.
#[derive(Default)]
struct ProbeConfig {
    flow: Option<FlowOverride>,
    flow_idle: Option<Duration>,
    sweep_period: Option<Duration>,
}

pub(super) struct AssociationProbe {
    state: std::sync::Mutex<ProbeState>,
    changed: tokio::sync::Notify,
    config: ProbeConfig,
}

impl AssociationProbe {
    fn new() -> Self {
        Self::with_config(ProbeConfig::default())
    }
    fn with_config(config: ProbeConfig) -> Self {
        Self {
            state: std::sync::Mutex::new(ProbeState {
                slots: std::array::from_fn(|_| ProbeSlot::default()),
                phase: "created",
                sent: 0,
                maximum_live: 0,
                refused_slot: None,
                refused_live: 0,
                refused_full_original_map: false,
                cap_first_generation: None,
                refusal_count: 0,
                existing_first_queued: 0,
                unexpected: false,
                validity_complete: false,
                control_closed: false,
                shutdown_joined: false,
                malformed: 0,
                source_rejected_before_latch: 0,
                source_rejected_after_latch: 0,
                zero_declaration_latches: 0,
                original: OriginalCaseObservation::default(),
                stale_drops: Vec::new(),
                queue_full_drops: 0,
                max_queued_at_full: 0,
                workers_joined: None,
            }),
            changed: tokio::sync::Notify::new(),
            config,
        }
    }
    pub(super) fn flow_override(
        &self,
        target: &ConnectTarget,
        generation: u64,
    ) -> Option<AssociateFlowRunner> {
        self.config
            .flow
            .as_ref()
            .map(|flow| flow(target, generation))
    }
    pub(super) fn flow_idle(&self) -> Option<Duration> {
        self.config.flow_idle
    }
    pub(super) fn sweep_period(&self) -> Option<Duration> {
        self.config.sweep_period
    }
    pub(super) fn stale_downlink_dropped(
        &self,
        target: &ConnectTarget,
        stale_generation: u64,
        current_generation: Option<u64>,
        activity_unchanged: bool,
    ) {
        let mut state = self.state();
        if state.stale_drops.len() < 64 {
            state.stale_drops.push(StaleDrop {
                target: target.clone(),
                stale_generation,
                current_generation,
                activity_unchanged,
            });
        }
        drop(state);
        self.changed.notify_one();
    }
    pub(super) fn queue_full(&self, _target: &ConnectTarget, _generation: u64, queued: usize) {
        let mut state = self.state();
        state.queue_full_drops += 1;
        state.max_queued_at_full = state.max_queued_at_full.max(queued);
        drop(state);
        self.changed.notify_one();
    }
    pub(super) fn indirect_workers_joined(
        &self,
        report: super::super::association_workers::WorkerJoinReport,
    ) {
        self.state().workers_joined = Some(report);
        self.changed.notify_one();
    }
    fn state(&self) -> std::sync::MutexGuard<'_, ProbeState> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }
    fn phase(&self, phase: &'static str) {
        self.state().phase = phase;
    }
    fn expect_target(&self, index: usize, target: ConnectTarget) {
        let mut state = self.state();
        assert!(index < 129 && state.slots[index].target.is_none());
        state.slots[index].target = Some(target);
    }
    fn sent(&self) {
        self.state().sent += 1;
    }
    pub(super) fn admitted(&self, target: &ConnectTarget, generation: u64, live: usize) {
        let mut state = self.state();
        if let Some(index) = state
            .slots
            .iter()
            .position(|slot| slot.target.as_ref() == Some(target))
        {
            let slot = &mut state.slots[index];
            slot.generation = Some(generation);
            slot.admissions += 1;
            slot.live = true;
            state.maximum_live = state.maximum_live.max(live);
        } else {
            state.unexpected = true;
        }
        drop(state);
        self.changed.notify_one();
    }
    pub(super) fn retired(&self, target: &ConnectTarget, generation: u64) {
        let mut state = self.state();
        if let Some(slot) = state
            .slots
            .iter_mut()
            .find(|slot| slot.target.as_ref() == Some(target))
        {
            if slot.generation == Some(generation) {
                slot.live = false;
            }
        } else {
            state.unexpected = true;
        }
        drop(state);
        self.changed.notify_one();
    }
    pub(super) fn malformed(&self) {
        self.state().malformed += 1;
        self.changed.notify_one();
    }
    pub(super) fn zero_declaration_latched(&self) {
        self.state().zero_declaration_latches += 1;
        self.changed.notify_one();
    }
    pub(super) fn source_rejected(&self, latched: Option<SocketAddr>) {
        let mut state = self.state();
        if latched.is_none() {
            state.source_rejected_before_latch += 1;
        } else {
            state.source_rejected_after_latch += 1;
        }
        drop(state);
        self.changed.notify_one();
    }
    async fn wait_for(&self, ready: impl Fn(&ProbeState) -> bool) {
        loop {
            let notified = self.changed.notified();
            if ready(&self.state()) {
                return;
            }
            notified.await;
        }
    }
    pub(super) fn refused_at_cap(&self, target: &ConnectTarget, live: usize) {
        let mut state = self.state();
        state.refusal_count += 1;
        state.refused_slot = state
            .slots
            .iter()
            .position(|slot| slot.target.as_ref() == Some(target));
        state.refused_live = live;
        state.refused_full_original_map = live == 128
            && state.slots[..128]
                .iter()
                .all(|slot| slot.live && slot.admissions == 1)
            && state.slots[128].admissions == 0;
        state.cap_first_generation = state.slots[0].generation;
        drop(state);
        self.changed.notify_one();
    }
    pub(super) fn existing_queued(&self, target: &ConnectTarget, generation: u64) {
        let mut state = self.state();
        if state.slots[0].target.as_ref() == Some(target)
            && state.slots[0].generation == Some(generation)
        {
            state.existing_first_queued += 1;
        }
    }
    pub(super) fn control_closed(&self) {
        self.state().control_closed = true;
    }
    pub(super) fn shutdown_joined(&self) {
        self.state().shutdown_joined = true;
    }
    async fn cap_refusal(&self) {
        loop {
            let notified = self.changed.notified();
            if self.state().refusal_count != 0 {
                break;
            }
            notified.await;
        }
        let state = self.state();
        assert!(!state.unexpected && state.refusal_count == 1);
        assert_eq!(state.refused_slot, Some(128));
        assert_eq!(state.refused_live, 128);
        assert!(
            state.refused_full_original_map,
            "actual original 128-entry map at refusal"
        );
    }
    fn delivered(&self, index: usize) {
        self.state().slots[index].delivered = true;
    }
    fn complete_validity(&self) {
        let mut state = self.state();
        assert!(!state.unexpected && state.sent == 129 && state.maximum_live == 128);
        // The production cap counts pending/opening entries too. Require its
        // original 128-entry snapshot; the cap-absence case need not establish
        // the other 127 targets. Target zero is the authenticated control.
        assert!(state.refused_full_original_map && state.slots[128].admissions == 0);
        let first = &state.slots[0];
        assert!(
            first.live
                && first.admissions == 1
                && first.generation.is_some()
                && first.generation == state.cap_first_generation
                && first.delivered,
            "established first target retains its original generation at the cap"
        );
        state.validity_complete = true;
    }
    fn successful_post_cap_echo(&self) {
        let state = self.state();
        let first = &state.slots[0];
        assert!(
            state.validity_complete
                && first.live
                && first.admissions == 1
                && first.generation == state.cap_first_generation
                && state.existing_first_queued > 0,
            "authenticated post-cap echo uses the same existing first generation"
        );
    }
    fn successful_original_shutdown(&self) {
        let state = self.state();
        assert!(state.validity_complete && state.control_closed && state.shutdown_joined);
    }
    fn original_case_deadline(&self, end: Instant) {
        let mut state = self.state();
        state.original.deadline = Some(end);
        state.original.wall_origin = Some(std::time::Instant::now());
    }
    fn original_absence_started(&self) {
        let mut state = self.state();
        let original = &mut state.original;
        original.absence_started = true;
        original.remaining_ns_at_absence = original
            .deadline
            .map(|end| end.saturating_duration_since(Instant::now()).as_nanos());
        original.wall_elapsed_ns_at_absence =
            original.wall_origin.map(|start| start.elapsed().as_nanos());
    }
    fn original_absence_result(
        &self,
        result: &std::result::Result<
            std::io::Result<(usize, SocketAddr)>,
            tokio::time::error::Elapsed,
        >,
    ) {
        let mut state = self.state();
        let original = &mut state.original;
        original.absence_result = Some(match result {
            Err(_) => "outer_timeout",
            Ok(Ok((bytes, _))) => {
                original.absence_datagram_bytes = *bytes;
                "udp_datagram"
            }
            Ok(Err(error)) => {
                original.absence_io_error_kind = Some(match error.kind() {
                    std::io::ErrorKind::ConnectionReset => "connection_reset",
                    std::io::ErrorKind::ConnectionAborted => "connection_aborted",
                    std::io::ErrorKind::TimedOut => "timed_out",
                    std::io::ErrorKind::WouldBlock => "would_block",
                    std::io::ErrorKind::Interrupted => "interrupted",
                    std::io::ErrorKind::PermissionDenied => "permission_denied",
                    _ => "other",
                });
                original.absence_os_error = error.raw_os_error();
                "udp_io_error"
            }
        });
    }
    fn original_body_result<T>(
        &self,
        result: &std::result::Result<
            std::result::Result<T, tokio::task::JoinError>,
            tokio::time::error::Elapsed,
        >,
    ) {
        self.state().original.body_result = Some(match result {
            Ok(Ok(_)) => "completed",
            Ok(Err(error)) if error.is_panic() => "panicked",
            Ok(Err(error)) if error.is_cancelled() => "cancelled",
            Ok(Err(_)) => "join_error",
            Err(_) => "deadline_elapsed",
        });
    }
    fn original_association_result(
        &self,
        result: &std::result::Result<
            std::result::Result<anyhow::Result<()>, tokio::task::JoinError>,
            tokio::time::error::Elapsed,
        >,
    ) {
        self.state().original.association_result = Some(match result {
            Ok(Ok(Ok(()))) => "completed_ok",
            Ok(Ok(Err(_))) => "completed_err",
            Ok(Err(_)) => "join_error",
            Err(_) => "deadline_elapsed",
        });
    }
    fn report_original_results(&self) {
        // The exterior owner calls this ONLY after original cleanup attempts.
        // body_joined after cancellation is not an original-body success claim.
        let state = self.state();
        let original = &state.original;
        eprintln!("masque_original_results deadline_present={} absence_started={} remaining_ns_at_absence={} wall_elapsed_ns_at_absence={} absence_result={} absence_datagram_bytes={} absence_io_error_kind={} absence_os_error_present={} absence_os_error={} body_result={} association_result={}",
            original.deadline.is_some(), original.absence_started,
            original.remaining_ns_at_absence.unwrap_or(0), original.wall_elapsed_ns_at_absence.unwrap_or(0),
            original.absence_result.unwrap_or("not_observed"), original.absence_datagram_bytes,
            original.absence_io_error_kind.unwrap_or("not_observed"), original.absence_os_error.is_some(),
            original.absence_os_error.unwrap_or(0), original.body_result.unwrap_or("not_observed"),
            original.association_result.unwrap_or("not_polled_due_body_failure"));
    }

    fn report(&self, body_joined: bool, children_joined: usize, child_count: usize, cleanup: bool) {
        let state = self.state();
        // Output happens after cleanup observations, never before aborting a child.
        eprintln!("masque_association_phase phase={} sent={} admitted={} delivered={} max_live={} cap_live={} cap_valid={} established_first={} other_targets_delivered={} validity={} control={} shutdown={} body_joined={} children_joined={} children={} cleanup_confirmed={}",
            state.phase, state.sent,
            state.slots.iter().filter(|slot| slot.admissions != 0).count(),
            state.slots.iter().filter(|slot| slot.delivered).count(), state.maximum_live,
            state.refused_live, state.refused_full_original_map,
            state.slots[0].delivered, state.slots[1..128].iter().filter(|slot| slot.delivered).count(), state.validity_complete,
            state.control_closed, state.shutdown_joined, body_joined, children_joined,
            child_count, cleanup);
        eprintln!(
            "masque_association_indirect_workers {:?}",
            state.workers_joined
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChildKind {
    Server,
    Association,
}

// Drop is a cancellation request, never a joined/reaped claim. The exterior
// parent retains this guard through timeout_at(&mut handle), and records joins.
struct OwnedJoin<T> {
    handle: JoinHandle<T>,
    joined: bool,
}
impl<T> Drop for OwnedJoin<T> {
    fn drop(&mut self) {
        if !self.joined {
            self.handle.abort();
        }
    }
}
struct CaseChild {
    kind: ChildKind,
    owner: OwnedJoin<anyhow::Result<()>>,
}
struct CaseCustody(std::sync::Mutex<Vec<CaseChild>>);
impl CaseCustody {
    fn new() -> Self {
        Self(std::sync::Mutex::new(Vec::with_capacity(2)))
    }
    fn spawn<F>(&self, kind: ChildKind, future: F)
    where
        F: std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        let mut children = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let owner = OwnedJoin {
            handle: tokio::spawn(future),
            joined: false,
        };
        children.push(CaseChild { kind, owner });
    }
    fn take(&self) -> Vec<CaseChild> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(|error| error.into_inner()))
    }
}

async fn association_observed(
    settings: RelaySettings,
    custody: &CaseCustody,
    probe: std::sync::Arc<AssociationProbe>,
) -> (TcpStream, super::super::test_udp::Socket, SocketAddr) {
    let policy = UdpAssociateSourcePolicy::control_only("127.0.0.1".parse().unwrap());
    let (control, address) =
        association_observed_with_policy(settings, custody, probe, policy).await;
    let app = super::super::test_udp::bind_async();
    (control, app, address)
}

async fn association_observed_with_policy(
    settings: RelaySettings,
    custody: &CaseCustody,
    probe: std::sync::Arc<AssociationProbe>,
    policy: UdpAssociateSourcePolicy,
) -> (TcpStream, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_peer = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (control, _) = listener.accept().await.unwrap();
    let socket = super::super::test_udp::bind_async();
    let address = socket.local_addr().unwrap();
    custody.spawn(ChildKind::Association, async move {
        let (socket, ipv6_guard) = socket.into_parts();
        let _ipv6_guard = ipv6_guard;
        run_udp_association_observed(
            UdpSessionControl::SocksControl(control),
            socket,
            &settings,
            &policy::RelaySessionProfile::default(),
            super::super::TunnelTransportFamily::MasqueDerived,
            policy,
            Some(probe),
        )
        .await
    });
    (control_peer, address)
}

#[derive(Clone, Copy)]
enum OriginalCase {
    CapAbsence,
    ExistingEcho,
    FailureAfterFirstEcho,
}

fn association_target() -> super::super::test_udp::Socket {
    // Reserve in the same port space as Quinn's dual-stack client sockets.
    // Darwin's ephemeral allocator can otherwise reuse an IPv4 target's port,
    // diverting handshake replies to that target instead of the client.
    // All fixture destinations remain 127.0.0.1; this reserves both port spaces.
    super::super::test_udp::bind_async()
}

#[tokio::test]
async fn association_target_reserves_dual_stack_client_port() {
    // Exercise ephemeral allocation too: an explicit-port bind alone does not
    // reproduce Darwin assigning an IPv6 client an occupied IPv4 target port.
    for _ in 0..8 {
        let mut targets = Vec::new();
        let mut clients = Vec::new();
        for _ in 0..128 {
            targets.push(association_target());
        }
        for _ in 0..128 {
            let client = quinn::Endpoint::client("[::]:0".parse().unwrap()).unwrap();
            assert!(
                targets
                    .iter()
                    .all(|target| target.local_addr().unwrap().port()
                        != client.local_addr().unwrap().port()),
                "a Quinn client must not bind a live fixture target's port"
            );
            clients.push(client);
        }
        drop(clients);
        tokio::task::yield_now().await;
    }
}

async fn observed_original_body(
    case: OriginalCase,
    custody: std::sync::Arc<CaseCustody>,
    probe: std::sync::Arc<AssociationProbe>,
) -> Fixture {
    probe.phase("fixture_start");
    let fixture = Fixture::start_with_custody(Some(&custody)).await;
    probe.phase("association_start");
    let (control, app, address) =
        association_observed(fixture.settings.clone(), &custody, probe.clone()).await;
    let mut targets = Vec::new();
    for index in 0..129u16 {
        let target = association_target();
        let marker = index.to_be_bytes();
        let destination = ConnectTarget {
            host: "127.0.0.1".into(),
            port: target.local_addr().unwrap().port(),
        };
        probe.expect_target(usize::from(index), destination.clone());
        let packet = socks5::encode_udp_packet(&destination, &marker).unwrap();
        probe.phase("original_udp_send");
        app.send_to(&packet, address).await.unwrap();
        probe.sent();
        if index == 0 {
            probe.phase("admitted_target_echo");
            echo_once(&target, &marker).await;
            let mut response = [0u8; 256];
            probe.phase("admitted_app_receipt");
            let (n, _) = app.recv_from(&mut response).await.unwrap();
            assert_eq!(
                socks5::parse_udp_packet(&response[..n]).unwrap().payload,
                marker
            );
            probe.delivered(usize::from(index));
            if matches!(case, OriginalCase::FailureAfterFirstEcho) {
                probe.phase("controlled_failure_after_first_echo");
                panic!("controlled fixture body failure");
            }
        }
        targets.push((target, marker));
        if matches!(case, OriginalCase::ExistingEcho)
            && index > 0
            && index < 128
            && (index % 8 == 0 || index == 127)
        {
            let start = usize::from((index - 1) / 8 * 8 + 1);
            let batch = &targets[start..=usize::from(index)];
            probe.phase("admitted_target_echo");
            futures::future::join_all(
                batch
                    .iter()
                    .map(|(target, marker)| echo_once(target, marker)),
            )
            .await;
            probe.phase("admitted_app_receipt");
            let mut received = [false; 8];
            for _ in batch {
                let mut response = [0u8; 256];
                let (n, _) = app.recv_from(&mut response).await.unwrap();
                let packet = socks5::parse_udp_packet(&response[..n]).unwrap();
                let offset = batch
                    .iter()
                    .position(|(_, marker)| packet.payload == *marker)
                    .expect("echo belongs to the current admitted batch");
                assert!(!received[offset], "duplicate admitted target echo");
                received[offset] = true;
                probe.delivered(start + offset);
            }
        }
    }
    // ExistingEcho establishes all 128 admitted flows in batches of at most 8,
    // confirming every echo before sending the next batch. Sequential Chrome
    // QUIC handshakes can exceed the 20s budget on macOS; a burst of 127 can
    // overflow the relay's UDP receive queue on Linux and lose the single post-cap
    // DATAGRAM even though the first flow remains healthy. No payload retries
    // or extra deadline are needed: all 128 flows must echo within the same
    // 20s budget, then target 129 must be refused before the first echoes again.
    // CapAbsence still exercises the cap with queued/opening targets in a burst.
    probe.phase("actual_cap_refusal");
    probe.cap_refusal().await;
    probe.complete_validity();
    match case {
        OriginalCase::CapAbsence => {
            probe.phase("original_129th_absence_assertion");
            probe.original_absence_started();
            let mut absent = [0u8; 8];
            let absence = tokio::time::timeout(
                Duration::from_secs(10),
                targets[128].0.recv_from(&mut absent),
            )
            .await;
            probe.original_absence_result(&absence);
            assert!(absence.is_err());
        }
        OriginalCase::FailureAfterFirstEcho => {
            unreachable!("controlled fixture body must fail after its first authenticated echo");
        }
        OriginalCase::ExistingEcho => {
            let marker = b"post-cap";
            let first = ConnectTarget {
                host: "127.0.0.1".into(),
                port: targets[0].0.local_addr().unwrap().port(),
            };
            probe.phase("original_post_cap_send");
            app.send_to(&socks5::encode_udp_packet(&first, marker).unwrap(), address)
                .await
                .unwrap();
            probe.phase("original_post_cap_target_echo");
            echo_once(&targets[0].0, marker).await;
            let mut response = [0u8; 256];
            probe.phase("original_post_cap_app_assertion");
            let (n, _) = app.recv_from(&mut response).await.unwrap();
            assert_eq!(
                socks5::parse_udp_packet(&response[..n]).unwrap().payload,
                marker
            );
            probe.successful_post_cap_echo();
        }
    }
    probe.phase("original_control_drop");
    drop(control);
    // The exterior parent performs the original association await within the
    // same original 20-second cutoff and retains the original fixture lifetime.
    fixture
}

async fn observed_original_case(case: OriginalCase, original_failure: &'static str) {
    let end = tokio::time::Instant::now() + Duration::from_secs(20);
    let custody = std::sync::Arc::new(CaseCustody::new());
    let probe = std::sync::Arc::new(AssociationProbe::new());
    probe.original_case_deadline(end);
    let mut body = OwnedJoin {
        handle: tokio::spawn(observed_original_body(case, custody.clone(), probe.clone())),
        joined: false,
    };
    let body_result = tokio::time::timeout_at(end, &mut body.handle).await;
    probe.original_body_result(&body_result);
    body.joined = body_result.is_ok();
    let body_panicked = matches!(&body_result, Ok(Err(error)) if error.is_panic());
    let (body_success, _fixture) = match body_result {
        Ok(Ok(fixture)) => (true, Some(fixture)),
        _ => (false, None),
    };
    // An expired/panicked body cannot continue registering new children after
    // a confirmed join. Abort first; diagnostics never precede cancellation.
    let mut cleanup_end = None;
    if !body.joined {
        body.handle.abort();
        let cutoff = tokio::time::Instant::now() + Duration::from_millis(500);
        cleanup_end = Some(cutoff);
        body.joined = tokio::time::timeout_at(cutoff, &mut body.handle)
            .await
            .is_ok();
    }
    let mut children = custody.take();
    let mut association_success = false;
    if body_success {
        probe.phase("original_association_join");
        if let Some(child) = children
            .iter_mut()
            .find(|child| child.kind == ChildKind::Association)
        {
            let result = tokio::time::timeout_at(end, &mut child.owner.handle).await;
            probe.original_association_result(&result);
            child.owner.joined = result.is_ok();
            association_success = matches!(result, Ok(Ok(Ok(()))));
        }
    }
    let cleanup_end =
        cleanup_end.unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_millis(500));
    // After the body's confirmed exit its control socket is dropped. Prefer the
    // real association close -> JoinSet::shutdown path within this ONE cleanup
    // cutoff, so cancellation of the outer association is not called a join of
    // its descendant flows. No new case deadline or payload is introduced.
    for child in &mut children {
        if child.kind == ChildKind::Association && !child.owner.joined {
            child.owner.joined = tokio::time::timeout_at(cleanup_end, &mut child.owner.handle)
                .await
                .is_ok();
            if !child.owner.joined {
                child.owner.handle.abort();
            }
        }
    }
    // The original fixture server still uses abort for disposal. Its direct
    // handle is retained and joined; server-runtime descendants are outside this
    // receipt and require the independent process supervisor, including on PASS.
    for child in &children {
        if !child.owner.joined {
            child.owner.handle.abort();
        }
    }
    for child in &mut children {
        if !child.owner.joined {
            child.owner.joined = tokio::time::timeout_at(cleanup_end, &mut child.owner.handle)
                .await
                .is_ok();
        }
    }
    let joined = children.iter().filter(|child| child.owner.joined).count();
    let has_association = children
        .iter()
        .any(|child| child.kind == ChildKind::Association);
    let descendant_join = !has_association || probe.state().shutdown_joined;
    let cleanup = body.joined && joined == children.len() && descendant_join;
    probe.report(body.joined, joined, children.len(), cleanup);
    probe.report_original_results();
    assert!(
        cleanup,
        "INVALID: owned fixture cleanup not confirmed within separate 500ms allowance"
    );
    if matches!(case, OriginalCase::FailureAfterFirstEcho) {
        let state = probe.state();
        assert!(
            body_panicked
                && children.len() == 2
                && state.phase == "controlled_failure_after_first_echo"
                && state.sent == 1
                && state.slots[0].admissions == 1
                && state.slots[0].delivered
                && state.control_closed
                && state.shutdown_joined,
            "INVALID: controlled failure lacked its real first-echo and shutdown preconditions"
        );
        drop(state);
        // Only this exterior failure follows the confirmed cleanup assertion and
        // real control preconditions; the inner task panic has a different text.
        panic!("{original_failure}");
    }
    assert!(
        body_success && association_success && children.len() == 2,
        "{original_failure}"
    );
    probe.successful_original_shutdown();
}

async fn echo_once(target: &UdpSocket, expected: &[u8]) -> SocketAddr {
    let mut buf = [0u8; 256];
    let (n, peer) = target.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], expected);
    target.send_to(&buf[..n], peer).await.unwrap();
    peer
}

#[tokio::test]
async fn malformed_and_frag_do_not_latch_peer_then_two_targets_survive() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let fixture = Fixture::start().await;
        let custody = CaseCustody::new();
        let probe = Arc::new(AssociationProbe::new());
        let (control, valid, address) =
            association_observed(fixture.settings.clone(), &custody, probe.clone()).await;
        let invalid = super::super::test_udp::bind_async();
        for bytes in [
            &b"\0\0"[..],
            &b"\0\0\x01\x01\x7f\0\0\x01\0\x35"[..],
            &b"\x01\0\0\x01\x7f\0\0\x01\0\x35"[..],
        ] {
            invalid.send_to(bytes, address).await.unwrap();
        }
        // Sending on another socket does not establish receive order. Require
        // rejection before the valid peer can mask an incorrect early latch.
        probe.wait_for(|state| state.malformed == 3).await;
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for (target, marker) in [
            (&first, b"first".as_slice()),
            (&second, b"second".as_slice()),
        ] {
            let packet = socks5::encode_udp_packet(
                &ConnectTarget {
                    host: "127.0.0.1".into(),
                    port: target.local_addr().unwrap().port(),
                },
                marker,
            )
            .unwrap();
            valid.send_to(&packet, address).await.unwrap();
            echo_once(target, marker).await;
            let mut response = [0u8; 256];
            let (n, _) = valid.recv_from(&mut response).await.unwrap();
            assert_eq!(
                socks5::parse_udp_packet(&response[..n]).unwrap().payload,
                marker
            );
        }
        drop(control);
        for mut child in custody.take() {
            (&mut child.owner.handle).await.unwrap().unwrap();
            child.owner.joined = true;
        }
    })
    .await
    .expect("bounded authenticated SOCKS association fixture");
}

#[tokio::test]
async fn declared_source_is_checked_before_first_latch_and_latch_never_moves() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let fixture = Fixture::start().await;
        let custody = CaseCustody::new();
        let probe = Arc::new(AssociationProbe::new());
        let declared = super::super::test_udp::bind_async();
        let foreign = super::super::test_udp::bind_async();
        let declared_addr = declared.local_addr().unwrap();
        // The SOCKS client declared its exact source. The foreign socket has
        // the same (control) IP, so only the declared port tells them apart.
        let policy = UdpAssociateSourcePolicy::new(
            declared_addr.ip(),
            socks5::DeclaredUdpSource {
                ip: Some(declared_addr.ip()),
                port: std::num::NonZeroU16::new(declared_addr.port()),
            },
        );
        let (control, address) = association_observed_with_policy(
            fixture.settings.clone(),
            &custody,
            probe.clone(),
            policy,
        )
        .await;
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_endpoint = ConnectTarget {
            host: "127.0.0.1".into(),
            port: target.local_addr().unwrap().port(),
        };
        probe.expect_target(0, target_endpoint.clone());
        let packet = |marker: &[u8]| socks5::encode_udp_packet(&target_endpoint, marker).unwrap();

        // A well-formed datagram from the foreign port reaches the association
        // first. It is refused while nothing is latched yet.
        foreign.send_to(&packet(b"foreign"), address).await.unwrap();
        probe
            .wait_for(|state| state.source_rejected_before_latch == 1)
            .await;
        declared
            .send_to(&packet(b"declared"), address)
            .await
            .unwrap();
        // The target's first datagram is the declared one: nothing from the
        // foreign port was forwarded.
        echo_once(&target, b"declared").await;
        let mut response = [0u8; 256];
        let (n, _) = declared.recv_from(&mut response).await.unwrap();
        assert_eq!(
            socks5::parse_udp_packet(&response[..n]).unwrap().payload,
            b"declared"
        );

        // After the latch the foreign port is still refused; it cannot move it.
        foreign
            .send_to(&packet(b"foreign-2"), address)
            .await
            .unwrap();
        probe
            .wait_for(|state| state.source_rejected_after_latch == 1)
            .await;
        declared
            .send_to(&packet(b"declared-2"), address)
            .await
            .unwrap();
        echo_once(&target, b"declared-2").await;
        let (n, _) = declared.recv_from(&mut response).await.unwrap();
        assert_eq!(
            socks5::parse_udp_packet(&response[..n]).unwrap().payload,
            b"declared-2"
        );
        {
            let state = probe.state();
            assert!(!state.unexpected, "only the declared target was admitted");
            assert_eq!(state.slots[0].admissions, 1);
            assert_eq!(state.malformed, 0);
            assert_eq!(state.source_rejected_before_latch, 1);
            assert_eq!(state.source_rejected_after_latch, 1);
            assert_eq!(
                state.zero_declaration_latches, 0,
                "a declared port is not a zero-declaration latch"
            );
        }
        let mut stray = [0u8; 64];
        assert_eq!(
            foreign.try_recv_from(&mut stray).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "the foreign port received a relay reply"
        );
        drop(control);
        for mut child in custody.take() {
            (&mut child.owner.handle).await.unwrap().unwrap();
            child.owner.joined = true;
        }
    })
    .await
    .expect("bounded declared-source association fixture");
}

#[tokio::test]
async fn zero_declaration_latch_is_counted_and_logged_once() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let fixture = Fixture::start().await;
        let custody = CaseCustody::new();
        let probe = Arc::new(AssociationProbe::new());
        let before = super::zero_declaration_latch_total();
        // RFC 1928 zeros: the client did not declare its source.
        let (control, app, address) =
            association_observed(fixture.settings.clone(), &custody, probe.clone()).await;
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = ConnectTarget {
            host: "127.0.0.1".into(),
            port: target.local_addr().unwrap().port(),
        };
        probe.expect_target(0, endpoint.clone());
        for marker in [b"first".as_slice(), b"second".as_slice()] {
            let packet = socks5::encode_udp_packet(&endpoint, marker).unwrap();
            app.send_to(&packet, address).await.unwrap();
            echo_once(&target, marker).await;
            let mut response = [0u8; 256];
            let (n, _) = app.recv_from(&mut response).await.unwrap();
            assert_eq!(
                socks5::parse_udp_packet(&response[..n]).unwrap().payload,
                marker
            );
        }
        assert_eq!(
            probe.state().zero_declaration_latches,
            1,
            "one latch per association, not per datagram"
        );
        // Other tests may latch concurrently; this one adds at least one.
        assert!(super::zero_declaration_latch_total() > before);
        drop(control);
        for mut child in custody.take() {
            (&mut child.owner.handle).await.unwrap().unwrap();
            child.owner.joined = true;
        }
    })
    .await
    .expect("bounded zero-declaration association fixture");
}

#[tokio::test]
async fn live_target_cap_drops_only_129th_and_control_close_joins() {
    observed_original_case(
        OriginalCase::CapAbsence,
        "bounded 128-target authenticated association fixture",
    )
    .await;
}

/// Advance paused time in slices shorter than the QUIC keep-alive.
///
/// One `advance` of 59s fires the 30s idle timeout before either endpoint
/// can read the keep-alive the other just wrote. On Darwin that leaves the
/// association closed and the later `recv_from` parked until the wall
/// watchdog. Slices of 5s stay inside the 10s keep-alive, and the real-time
/// pause lets the current-thread reactor exchange those datagrams without
/// moving the paused clock (the exterior hold already inhibits auto-advance).
async fn advance_paused(total: Duration) {
    let step = Duration::from_secs(5);
    let mut left = total;
    while left > Duration::ZERO {
        let slice = step.min(left);
        tokio::time::advance(slice).await;
        left -= slice;
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            let _ = tx.send(());
        });
        let _ = rx.await;
        tokio::task::yield_now().await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn idle_target_is_retired_and_same_target_reopens() {
    let end = std::time::Instant::now() + Duration::from_secs(20);
    let custody = std::sync::Arc::new(CaseCustody::new());
    let association_probe = std::sync::Arc::new(AssociationProbe::new());
    let clock_probe = std::sync::Arc::new(IdleClockProbe::default());
    let hold = IDLE_CLOCK_AUTO_ADVANCE_HOLD.then(|| IdleClockHold::new(end));
    let body_custody = custody.clone();
    let body_association = association_probe.clone();
    let body_clock = clock_probe.clone();
    wall_bounded(
        async move {
            body_clock.phase("fixture_start");
            let fixture = Fixture::start_with_custody(Some(&body_custody)).await;
            body_clock.phase("association_start");
            let (control, app, address) = association_observed(
                fixture.settings.clone(),
                &body_custody,
                body_association.clone(),
            )
            .await;
            let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let destination = ConnectTarget {
                host: "127.0.0.1".into(),
                port: target.local_addr().unwrap().port(),
            };
            body_association.expect_target(0, destination.clone());
            let first = socks5::encode_udp_packet(&destination, b"before-idle").unwrap();
            body_clock.phase("first_original_send");
            app.send_to(&first, address).await.unwrap();
            let relay_peer = echo_once(&target, b"before-idle").await;
            let mut response = [0u8; 256];
            body_clock.phase("first_original_app_receipt");
            app.recv_from(&mut response).await.unwrap();
            body_clock.first(&body_association);

            let paused = PausedClock::new(body_clock.clone());
            let origin = paused.origin;
            body_clock.begin_manual_jump("manual_59_in_progress");
            advance_paused(Duration::from_secs(59)).await;
            body_clock.observe("manual_59_before_real_io", origin, Duration::from_secs(59));
            target
                .send_to(b"downlink-active", relay_peer)
                .await
                .unwrap();
            body_clock.phase("downlink_active_original_app_receipt");
            let (n, _) = app.recv_from(&mut response).await.unwrap();
            assert_eq!(
                socks5::parse_udp_packet(&response[..n]).unwrap().payload,
                b"downlink-active"
            );
            body_clock.observe("manual_59_after_real_io", origin, Duration::from_secs(59));
            body_clock.begin_manual_jump("manual_61_in_progress");
            advance_paused(Duration::from_secs(2)).await;
            body_clock.observe("manual_61_before_real_io", origin, Duration::from_secs(61));
            let still_live = socks5::encode_udp_packet(&destination, b"still-live").unwrap();
            app.send_to(&still_live, address).await.unwrap();
            body_clock.phase("still_live_original_target_echo");
            echo_once(&target, b"still-live").await;
            body_clock.phase("still_live_original_app_receipt");
            app.recv_from(&mut response).await.unwrap();
            body_clock.observe("manual_61_after_real_io", origin, Duration::from_secs(61));
            body_clock.preserved(&body_association);
            body_clock.begin_manual_jump("manual_122_in_progress");
            advance_paused(Duration::from_secs(61)).await;
            body_clock.observe(
                "manual_122_before_real_io",
                origin,
                Duration::from_secs(122),
            );
            let reopened = socks5::encode_udp_packet(&destination, b"reopened").unwrap();
            app.send_to(&reopened, address).await.unwrap();
            body_clock.phase("reopened_original_target_echo");
            echo_once(&target, b"reopened").await;
            body_clock.phase("reopened_original_app_receipt");
            app.recv_from(&mut response).await.unwrap();
            body_clock.observe("manual_122_after_real_io", origin, Duration::from_secs(122));
            body_clock.replaced(&body_association);
            drop(paused);

            drop(control);
            // Exterior owns the original association join, still within native END.
            fixture
        },
        custody,
        association_probe,
        clock_probe,
        end,
        hold,
    )
    .await;
}

#[tokio::test]
async fn failed_target_generation_does_not_close_healthy_flow_and_reopens() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let fixture = Fixture::start().await;
        let custody = CaseCustody::new();
        let probe = Arc::new(AssociationProbe::new());
        let (control, app, address) =
            association_observed(fixture.settings.clone(), &custody, probe.clone()).await;
        let healthy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port_probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let failed_port = port_probe.local_addr().unwrap().port();
        drop(port_probe);
        let failed = ConnectTarget {
            host: "127.0.0.1".into(),
            port: failed_port,
        };
        let failed_packet = socks5::encode_udp_packet(&failed, b"will-fail").unwrap();
        probe.expect_target(0, failed.clone());
        app.send_to(&failed_packet, address).await.unwrap();
        // Wait for the actual failed generation, not a scheduler-dependent
        // grace period before rebinding its destination port.
        probe
            .wait_for(|state| state.slots[0].admissions == 1 && !state.slots[0].live)
            .await;

        let healthy_target = ConnectTarget {
            host: "127.0.0.1".into(),
            port: healthy.local_addr().unwrap().port(),
        };
        for marker in [b"healthy-one".as_slice(), b"healthy-two".as_slice()] {
            let packet = socks5::encode_udp_packet(&healthy_target, marker).unwrap();
            app.send_to(&packet, address).await.unwrap();
            echo_once(&healthy, marker).await;
            let mut response = [0u8; 256];
            let (n, _) = app.recv_from(&mut response).await.unwrap();
            assert_eq!(
                socks5::parse_udp_packet(&response[..n]).unwrap().payload,
                marker
            );
        }

        let recovered = UdpSocket::bind(("127.0.0.1", failed_port)).await.unwrap();
        let retry = socks5::encode_udp_packet(&failed, b"recovered").unwrap();
        app.send_to(&retry, address).await.unwrap();
        echo_once(&recovered, b"recovered").await;
        let mut response = [0u8; 256];
        let (n, _) = app.recv_from(&mut response).await.unwrap();
        assert_eq!(
            socks5::parse_udp_packet(&response[..n]).unwrap().payload,
            b"recovered"
        );

        drop(control);
        for mut child in custody.take() {
            (&mut child.owner.handle).await.unwrap().unwrap();
            child.owner.joined = true;
        }
    })
    .await
    .expect("bounded generation-isolated failure fixture");
}

#[tokio::test]
async fn stale_generation_downlink_cannot_refresh_or_escape_replacement() {
    let target = ConnectTarget {
        host: "127.0.0.1".into(),
        port: 443,
    };
    let (sender, _receiver) = mpsc::channel(1);
    let owner = tokio::spawn(std::future::pending::<()>());
    let mut tunnels = HashMap::new();
    let initial_activity = Instant::now();
    tunnels.insert(
        target.clone(),
        AssociateFlowEntry {
            generation: 2,
            sender,
            queued_bytes: Arc::default(),
            last_activity: initial_activity,
            abort: owner.abort_handle(),
        },
    );
    assert!(accept_associate_downlink(
        &mut tunnels,
        TaggedAssociateDownlink {
            generation: 1,
            packet: UdpPacket {
                target: target.clone(),
                payload: b"stale".to_vec(),
            },
        },
    )
    .is_none());
    assert_eq!(tunnels[&target].last_activity, initial_activity);
    assert_eq!(
        accept_associate_downlink(
            &mut tunnels,
            TaggedAssociateDownlink {
                generation: 2,
                packet: UdpPacket {
                    target: target.clone(),
                    payload: b"current".to_vec(),
                },
            },
        )
        .unwrap()
        .payload,
        b"current"
    );
    owner.abort();
    assert!(owner.await.unwrap_err().is_cancelled());
}

fn helper_entry(
    generation: u64,
    capacity: usize,
) -> (
    AssociateFlowEntry,
    mpsc::Receiver<QueuedDatagram>,
    JoinHandle<()>,
) {
    let (sender, receiver) = mpsc::channel(capacity);
    let owner = tokio::spawn(std::future::pending::<()>());
    let entry = AssociateFlowEntry {
        generation,
        sender,
        queued_bytes: Arc::default(),
        last_activity: Instant::now(),
        abort: owner.abort_handle(),
    };
    (entry, receiver, owner)
}

#[tokio::test]
async fn full_flow_queue_drops_only_that_datagram_and_other_flow_progresses() {
    let (mut full, mut full_receiver, full_owner) = helper_entry(1, ASSOCIATE_TARGET_QUEUE);
    for index in 0..256u16 {
        assert!(matches!(
            queue_associate_payload(&mut full, index.to_be_bytes().to_vec()),
            AssociateQueueResult::Queued
        ));
    }
    assert!(matches!(
        queue_associate_payload(&mut full, b"dropped".to_vec()),
        AssociateQueueResult::Full
    ));
    // The refused datagram released its charge; only the 256 queued remain.
    assert_eq!(
        full.queued_bytes.load(std::sync::atomic::Ordering::Acquire),
        512
    );
    for index in 0..256u16 {
        assert_eq!(
            full_receiver.recv().await.unwrap().payload,
            index.to_be_bytes()
        );
    }
    assert_eq!(
        full.queued_bytes.load(std::sync::atomic::Ordering::Acquire),
        0
    );

    let (mut other, mut other_receiver, other_owner) = helper_entry(2, 1);
    assert!(matches!(
        queue_associate_payload(&mut other, b"other-progress".to_vec()),
        AssociateQueueResult::Queued
    ));
    assert_eq!(
        other_receiver.recv().await.unwrap().payload,
        b"other-progress"
    );
    full_owner.abort();
    other_owner.abort();
    assert!(full_owner.await.unwrap_err().is_cancelled());
    assert!(other_owner.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn queued_uplink_bytes_are_capped_per_target_before_slots_run_out() {
    let (mut stalled, mut receiver, owner) = helper_entry(1, ASSOCIATE_TARGET_QUEUE);
    let datagram = vec![0x5a; 8_000];
    let mut queued = 0usize;
    while matches!(
        queue_associate_payload(&mut stalled, datagram.clone()),
        AssociateQueueResult::Queued
    ) {
        queued += 1;
        assert!(queued <= ASSOCIATE_TARGET_QUEUE);
    }
    // The byte cap, not the 256 slots, refused the next datagram.
    assert_eq!(queued, ASSOCIATE_TARGET_QUEUED_BYTES / datagram.len());
    let charged = stalled
        .queued_bytes
        .load(std::sync::atomic::Ordering::Acquire);
    assert_eq!(charged, queued * datagram.len());
    assert!(charged <= ASSOCIATE_TARGET_QUEUED_BYTES);
    // A small datagram that fits the remaining bytes is still admitted.
    let room = ASSOCIATE_TARGET_QUEUED_BYTES - charged;
    assert!(matches!(
        queue_associate_payload(&mut stalled, vec![1; room]),
        AssociateQueueResult::Queued
    ));
    assert!(matches!(
        queue_associate_payload(&mut stalled, vec![1]),
        AssociateQueueResult::Full
    ));
    // Consuming one datagram releases exactly its charge.
    drop(receiver.recv().await.unwrap());
    assert_eq!(
        stalled
            .queued_bytes
            .load(std::sync::atomic::Ordering::Acquire),
        ASSOCIATE_TARGET_QUEUED_BYTES - datagram.len()
    );
    owner.abort();
    assert!(owner.await.unwrap_err().is_cancelled());
}

/// An echo flow injected into the production per-target runner.
fn echo_flow(target: ConnectTarget) -> AssociateFlowRunner {
    Box::new(
        move |mut uplink: mpsc::Receiver<Vec<u8>>,
              downlink: mpsc::Sender<UdpPacket>|
              -> AssociateFlowFuture {
            Box::pin(async move {
                while let Some(payload) = uplink.recv().await {
                    let mut reply = b"fresh:".to_vec();
                    reply.extend_from_slice(&payload);
                    let packet = UdpPacket {
                        target: target.clone(),
                        payload: reply,
                    };
                    if downlink.send(packet).await.is_err() {
                        break;
                    }
                }
                Ok(())
            })
        },
    )
}

async fn app_reply(app: &super::super::test_udp::Socket, within: Duration) -> Option<Vec<u8>> {
    let mut buffer = vec![0u8; 70_000];
    match tokio::time::timeout(within, app.recv_from(&mut buffer)).await {
        Ok(Ok((n, _))) => Some(socks5::parse_udp_packet(&buffer[..n]).unwrap().payload),
        Ok(Err(error)) => panic!("app receive: {error}"),
        Err(_) => None,
    }
}

async fn join_association(custody: CaseCustody) {
    for mut child in custody.take() {
        let result = tokio::time::timeout(Duration::from_secs(5), &mut child.owner.handle)
            .await
            .expect("association joins after control close");
        child.owner.joined = true;
        result.unwrap().unwrap();
    }
}

/// Finding 47: a generation retired while its task is still running (abort is
/// only a request) emits a late downlink after the replacement exists. The
/// live dispatcher must drop it without refreshing the replacement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retired_generation_late_downlink_after_replacement_is_dropped_live() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let target = ConnectTarget {
            host: "198.51.100.47".into(),
            port: 4701,
        };
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Arc::new(std::sync::Mutex::new(Some(release_rx)));
        let flow: FlowOverride = Arc::new(move |target: &ConnectTarget, generation: u64| {
            if generation != 1 {
                return echo_flow(target.clone());
            }
            let target = target.clone();
            let release = release_rx.clone();
            Box::new(
                move |mut uplink: mpsc::Receiver<Vec<u8>>, downlink: mpsc::Sender<UdpPacket>| {
                    Box::pin(async move {
                        let _first = uplink.recv().await;
                        let release = release
                            .lock()
                            .unwrap()
                            .take()
                            .expect("one first generation");
                        // Stay inside this poll: the sweep retires and aborts the
                        // generation, but an abort cannot interrupt a running poll.
                        tokio::task::block_in_place(|| release.recv().expect("released"));
                        downlink
                            .try_send(UdpPacket {
                                target,
                                payload: b"stale-generation-one".to_vec(),
                            })
                            .expect("late downlink queued");
                        Ok(())
                    }) as AssociateFlowFuture
                },
            ) as AssociateFlowRunner
        });
        let probe = Arc::new(AssociationProbe::with_config(ProbeConfig {
            flow: Some(flow),
            flow_idle: Some(Duration::from_secs(1)),
            sweep_period: Some(Duration::from_millis(50)),
        }));
        probe.expect_target(0, target.clone());
        let custody = CaseCustody::new();
        let (control, app, address) =
            association_observed(RelaySettings::default(), &custody, probe.clone()).await;
        let send = |payload: &'static [u8]| socks5::encode_udp_packet(&target, payload).unwrap();

        app.send_to(&send(b"one"), address).await.unwrap();
        probe
            .wait_for(|state| {
                state.slots[0].admissions == 1 && state.slots[0].generation == Some(1)
            })
            .await;
        // The idle sweep retires generation one while its poll is parked.
        probe.wait_for(|state| !state.slots[0].live).await;
        app.send_to(&send(b"two"), address).await.unwrap();
        probe
            .wait_for(|state| state.slots[0].admissions == 2 && state.slots[0].live)
            .await;
        assert_eq!(probe.state().slots[0].generation, Some(2));
        assert_eq!(
            app_reply(&app, Duration::from_secs(5)).await.unwrap(),
            b"fresh:two"
        );

        // Release the retired generation: its downlink reaches the dispatcher.
        release_tx.send(()).unwrap();
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            probe.wait_for(|state| !state.stale_drops.is_empty()),
        )
        .await;
        app.send_to(&send(b"three"), address).await.unwrap();
        assert_eq!(
            app_reply(&app, Duration::from_secs(5)).await.unwrap(),
            b"fresh:three",
            "the replacement's reply, never the retired generation's"
        );
        assert_eq!(app_reply(&app, Duration::from_millis(300)).await, None);
        let drops = probe.state().stale_drops.clone();
        assert_eq!(drops.len(), 1, "{drops:?}");
        assert_eq!(drops[0].target, target);
        assert_eq!(drops[0].stale_generation, 1);
        assert_eq!(drops[0].current_generation, Some(2));
        assert!(
            drops[0].activity_unchanged,
            "a stale downlink refreshed the replacement"
        );
        assert!(!probe.state().unexpected);

        drop(control);
        join_association(custody).await;
        assert!(probe.state().shutdown_joined);
    })
    .await
    .expect("bounded live stale-generation fixture");
}

/// Finding 47: a target whose flow never consumes keeps at most its byte cap
/// queued; the dispatcher never awaits its queue, so another target's
/// datagrams and replies keep moving.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_target_queue_is_byte_bounded_and_other_target_progresses_live() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let stalled = ConnectTarget {
            host: "198.51.100.48".into(),
            port: 4801,
        };
        let progressing = ConnectTarget {
            host: "198.51.100.48".into(),
            port: 4802,
        };
        let stalled_port = stalled.port;
        let flow: FlowOverride = Arc::new(move |target: &ConnectTarget, _generation: u64| {
            if target.port != stalled_port {
                return echo_flow(target.clone());
            }
            Box::new(
                |uplink: mpsc::Receiver<Vec<u8>>, downlink: mpsc::Sender<UdpPacket>| {
                    Box::pin(async move {
                        // Holds both channels and never reads its uplink.
                        let _never_read = (uplink, downlink);
                        std::future::pending::<()>().await;
                        Ok(())
                    }) as AssociateFlowFuture
                },
            ) as AssociateFlowRunner
        });
        let probe = Arc::new(AssociationProbe::with_config(ProbeConfig {
            flow: Some(flow),
            ..ProbeConfig::default()
        }));
        probe.expect_target(0, stalled.clone());
        probe.expect_target(1, progressing.clone());
        let custody = CaseCustody::new();
        let (control, app, address) =
            association_observed(RelaySettings::default(), &custody, probe.clone()).await;
        // More datagrams than the 256 queue slots, each 8000 bytes.
        let bulk = socks5::encode_udp_packet(&stalled, &[0x5a; 8_000]).unwrap();
        // Paced so the kernel receive buffer never drops them before dispatch.
        for _ in 0..300 {
            app.send_to(&bulk, address).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let probe_message = socks5::encode_udp_packet(&progressing, b"progress").unwrap();
        app.send_to(&probe_message, address).await.unwrap();
        assert_eq!(
            app_reply(&app, Duration::from_secs(5)).await.as_deref(),
            Some(&b"fresh:progress"[..]),
            "a stalled target must not block another target"
        );
        {
            let state = probe.state();
            assert!(
                state.slots[0].live && state.slots[1].live && !state.unexpected,
                "stalled live={} admissions={} progressing live={} admissions={} unexpected={}",
                state.slots[0].live,
                state.slots[0].admissions,
                state.slots[1].live,
                state.slots[1].admissions,
                state.unexpected
            );
            // At most 1 + 65 of the 300 were accepted; the rest were dropped.
            assert!(
                state.queue_full_drops >= 200,
                "drops={}",
                state.queue_full_drops
            );
            assert!(
                state.max_queued_at_full <= ASSOCIATE_TARGET_QUEUED_BYTES,
                "queued={}",
                state.max_queued_at_full
            );
        }
        drop(control);
        join_association(custody).await;
    })
    .await
    .expect("bounded live stalled-queue fixture");
}

struct SlowDrop(Arc<std::sync::atomic::AtomicUsize>);
impl Drop for SlowDrop {
    fn drop(&mut self) {
        // An aborted connection driver may take time to unwind its state.
        std::thread::sleep(Duration::from_millis(200));
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Finding 47: the flows' indirect workers (connection-driver tasks and QUIC
/// endpoints) of a retired and of a live generation are joined before the
/// association reports shutdown, not merely aborted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn association_close_joins_indirect_workers_of_every_generation() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let retired = ConnectTarget {
            host: "198.51.100.49".into(),
            port: 4901,
        };
        let live = ConnectTarget {
            host: "198.51.100.49".into(),
            port: 4902,
        };
        let dropped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let retired_port = retired.port;
        let flow_dropped = dropped.clone();
        let flow: FlowOverride = Arc::new(move |target: &ConnectTarget, _generation: u64| {
            let dropped = flow_dropped.clone();
            let target = target.clone();
            let fails = target.port == retired_port;
            Box::new(
                move |mut uplink: mpsc::Receiver<Vec<u8>>, downlink: mpsc::Sender<UdpPacket>| {
                    Box::pin(async move {
                        // Built before the spawn: an abort before the first
                        // poll still drops (and slowly cancels) it with the future.
                        let slow = SlowDrop(dropped);
                        let _driver = super::super::association_workers::AdoptedWorker(
                            tokio::spawn(async move {
                                let _slow = slow;
                                std::future::pending::<()>().await;
                            }),
                        );
                        let endpoint =
                            quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
                        let _endpoint = CloseEndpointOnDrop(endpoint);
                        while let Some(payload) = uplink.recv().await {
                            if fails {
                                anyhow::bail!("injected target failure");
                            }
                            let packet = UdpPacket {
                                target: target.clone(),
                                payload,
                            };
                            if downlink.send(packet).await.is_err() {
                                break;
                            }
                        }
                        Ok(())
                    }) as AssociateFlowFuture
                },
            ) as AssociateFlowRunner
        });
        let probe = Arc::new(AssociationProbe::with_config(ProbeConfig {
            flow: Some(flow),
            ..ProbeConfig::default()
        }));
        probe.expect_target(0, retired.clone());
        probe.expect_target(1, live.clone());
        let custody = CaseCustody::new();
        let (control, app, address) =
            association_observed(RelaySettings::default(), &custody, probe.clone()).await;
        app.send_to(
            &socks5::encode_udp_packet(&retired, b"fail").unwrap(),
            address,
        )
        .await
        .unwrap();
        probe
            .wait_for(|state| state.slots[0].admissions == 1 && !state.slots[0].live)
            .await;
        app.send_to(&socks5::encode_udp_packet(&live, b"live").unwrap(), address)
            .await
            .unwrap();
        assert_eq!(
            app_reply(&app, Duration::from_secs(5)).await.unwrap(),
            b"live"
        );

        drop(control);
        join_association(custody).await;
        // Both slow driver cancellations finished before the association returned.
        assert_eq!(
            dropped.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "{:?}",
            probe.state().workers_joined
        );
        let state = probe.state();
        assert!(state.shutdown_joined);
        let report = state.workers_joined.expect("join report");
        // Two driver tasks and two endpoints; any not reaped earlier joined now.
        assert_eq!(report.adopted_total, 4, "{report:?}");
        assert_eq!(
            report.unfinished + report.draining + report.detached,
            0,
            "{report:?}"
        );
    })
    .await
    .expect("bounded indirect-worker join fixture");
}

#[tokio::test]
async fn admitted_flow_still_echoes_after_129th_target_attempt() {
    observed_original_case(
        OriginalCase::ExistingEcho,
        "bounded post-cap established-flow fixture",
    )
    .await;
}

#[tokio::test]
#[should_panic(
    expected = "controlled failure after authenticated first echo and confirmed cleanup"
)]
async fn controlled_failure_after_first_authenticated_echo_keeps_parent_custody() {
    observed_original_case(
        OriginalCase::FailureAfterFirstEcho,
        "controlled failure after authenticated first echo and confirmed cleanup",
    )
    .await;
}
