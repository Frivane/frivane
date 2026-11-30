//! B-06 macOS LAN gateway, step G4: the root helper's state machine.
//!
//! The helper (`dev.aegis.macos.Gateway`, a launchd daemon registered by
//! the host with `SMAppService`) is the only AEGIS process that changes pf
//! or a sysctl. Everything it does goes through [`System`], so the order
//! of every change, the journal writes and the crash resume are tested
//! with a fake (`gateway_helper_tests.rs`); `gateway_sys` is the macOS
//! implementation (fixed argv to `/sbin/pfctl`, `sysctlbyname`,
//! `getifaddrs`, root-owned files).
//!
//! States (design §5.7):
//!
//! ```text
//! OFF --enable(admin, valid scope)--> CLOSED --gate open + utun verified--> ADMITTED
//! ADMITTED --utun gone | no reply 1 s | generation change | tamper | gate closed--> CLOSED
//! CLOSED/ADMITTED --disable--> RETIRING --baseline verified--> OFF
//! start (any journal) --> CLOSED first; unreadable journal --> LOCKED
//! ```
//!
//! Invariants the tests pin:
//!
//! - OFF changes nothing: no pf call, no sysctl write (MA01). A scope is
//!   refused before any change when it, its capability, the OS build or
//!   the live bridge does not admit.
//! - Outside OFF, forwarding is held at 0 (D4) and re-asserted every tick.
//! - ADMITTED rules exist only after CLOSED verified, a provider reply with
//!   the gate open and a utun cross-check; any doubt re-renders CLOSED
//!   before the provider is told to Hold, and a CLOSED load that fails
//!   flushes the anchor so no `route-to` outlives the utun it names. A Hold
//!   that never returns cannot keep those rules: the anchor moves first,
//!   and the gateway reply wait is bounded.
//! - A crash at any point resumes CLOSED (or finishes RETIRING) from the
//!   journal; OFF restores the forwarding baseline, releases the pf token
//!   and leaves the foreign anchors (Internet Sharing, AirDrop, ALF) as
//!   they were.
use crate::gateway_journal::{
    restored_forwarding, resume, Forwarding, Journal, JournalState, Resume,
};
use crate::gateway_pf::{
    argv_enable, argv_flush, argv_kill, argv_load, argv_main, argv_release, argv_show, argv_status,
    argv_table, info_enabled, main_references_com_apple, parse_enable_token, references_token,
    render, verify, verify_absent, Readback, Rendered, TunnelIdentity, PFCTL, TABLES,
    TUNNEL_ADDRESS,
};
use crate::gateway_scope::{
    admit_authority, admit_live, kernel_build_admitted, Authority, BuildStatus, GatewayCapability,
    GatewayScope, InterfaceView, LanGeneration, BUILD_AUTHORITY_POLICY,
};
use crate::gateway_wire::{
    HeartbeatMode, HeartbeatReport, HeartbeatRequest, HelperStatus, HELPER_TIMEOUT_MS,
};
use std::net::Ipv4Addr;

/// The full pf read-back runs every this many ticks (200 ms each, so about
/// once a second). Forwarding, the bridge, the utun and the heartbeat are
/// checked every tick; with forwarding held at 0 a pf flush or disable
/// forwards nothing in between (design §6), it only interrupts service.
pub const PF_VERIFY_EVERY_TICKS: u64 = 5;

/// One `pfctl` run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PfOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

/// What the helper reads of the AEGIS utun to cross-check the provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelView {
    pub index: u32,
    pub mtu: u16,
    pub up: bool,
    pub point_to_point: bool,
    pub ipv4: Vec<Ipv4Addr>,
}

/// The helper's root-owned files.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stored {
    Journal,
    Scope,
    Capability,
}

/// Everything the helper does to the system.
pub trait System {
    /// `kern.osversion`.
    fn kernel_build(&self) -> Result<String, &'static str>;
    fn forwarding(&self) -> Result<Forwarding, &'static str>;
    fn set_forwarding(&mut self, value: Forwarding) -> Result<(), &'static str>;
    /// Run `/sbin/pfctl` with exactly `argv` (argv[0] is the program) and
    /// `stdin`, never through a shell.
    fn pfctl(&mut self, argv: &[String], stdin: Option<&[u8]>) -> Result<PfOutput, &'static str>;
    fn interface(&self, name: &str) -> Result<Option<InterfaceView>, &'static str>;
    fn tunnel(&self, name: &str) -> Result<Option<TunnelView>, &'static str>;
    /// The interface of the IPv4 default route.
    fn primary_interface(&self) -> Result<Option<String>, &'static str>;
    /// Whether a sharing bridge (`bridge100` and up) is up.
    fn sharing_active(&self) -> bool;
    fn heartbeat(
        &mut self,
        request: &HeartbeatRequest,
        scope: &[u8],
    ) -> Result<HeartbeatReport, &'static str>;
    fn read(&self, file: Stored) -> Result<Option<Vec<u8>>, &'static str>;
    fn write(&mut self, file: Stored, bytes: &[u8]) -> Result<(), &'static str>;
    fn remove(&mut self, file: Stored) -> Result<(), &'static str>;
    /// A monotonic clock in milliseconds.
    fn now_ms(&self) -> u64;
    /// An OFF journal is an explicit reconciliation, not a lease/admission.
    fn confirm_off(&mut self) -> Result<(), &'static str> {
        Ok(())
    }
    /// Revoke admission even when the journal/scope is unreadable.
    fn hold_provider(&mut self) {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelperState {
    Off,
    Closed,
    Admitted,
    Locked,
    Retiring,
}

impl HelperState {
    pub const fn token(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Closed => "closed",
            Self::Admitted => "admitted",
            Self::Locked => "locked",
            Self::Retiring => "retiring",
        }
    }
}

/// A digest for a journal written while no scope is known (LOCKED).
const UNKNOWN_SCOPE: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub struct Helper<S: System> {
    sys: S,
    state: HelperState,
    reason: &'static str,
    journal: Option<Journal>,
    scope: Option<GatewayScope>,
    authority: Option<Authority>,
    lan: Option<LanGeneration>,
    tunnel: Option<TunnelIdentity>,
    rendered: Option<Rendered>,
    /// CLOSED loaded and verified for the current generation.
    closed_verified: bool,
    /// The OS build admits ADMITTED (checked at enable and at start).
    build_admitted: bool,
    seq: u64,
    last_open_ms: Option<u64>,
    ticks: u64,
    /// The foreign anchors seen when the current opt-out began.
    anchors_before: Option<Vec<String>>,
    off_pending: bool,
}

impl<S: System> Helper<S> {
    pub fn new(sys: S) -> Self {
        Self {
            sys,
            state: HelperState::Off,
            reason: "not_enabled",
            journal: None,
            scope: None,
            authority: None,
            lan: None,
            tunnel: None,
            rendered: None,
            closed_verified: false,
            build_admitted: false,
            seq: 0,
            last_open_ms: None,
            ticks: 0,
            anchors_before: None,
            off_pending: false,
        }
    }

    pub fn state(&self) -> HelperState {
        self.state
    }
    pub fn reason(&self) -> &'static str {
        self.reason
    }
    pub fn system(&self) -> &S {
        &self.sys
    }
    pub fn system_mut(&mut self) -> &mut S {
        &mut self.sys
    }
    pub fn into_system(self) -> S {
        self.sys
    }

    // -----------------------------------------------------------------
    // Start

    /// Resume from the journal: OFF changes nothing; CLOSED or ADMITTED
    /// re-render CLOSED first; RETIRING finishes the opt-out; an unreadable
    /// journal locks.
    pub fn start(&mut self) {
        let bytes = match self.sys.read(Stored::Journal) {
            Ok(bytes) => bytes,
            Err(code) => return self.lock(code),
        };
        match resume(bytes.as_deref()) {
            Resume::Off => {
                self.state = HelperState::Off;
                self.reason = "not_enabled";
                // An opt-in interrupted before its journal left only files
                // that change nothing; remove them so OFF is clean.
                for file in [Stored::Capability, Stored::Scope] {
                    if self.sys.read(file).ok().flatten().is_some() {
                        let _ = self.sys.remove(file);
                    }
                }
                self.reconcile_off();
            }
            Resume::Close(journal) => {
                self.journal = Some(journal);
                if let Err(code) = self.reload_scope() {
                    return self.lock(code);
                }
                self.state = HelperState::Closed;
                let _ = self.enter_closed("resumed");
            }
            Resume::Retire(journal) => {
                self.journal = Some(journal);
                let _ = self.reload_scope();
                self.state = HelperState::Retiring;
                self.reason = "retiring";
                let _ = self.continue_opt_out();
            }
            Resume::Lock(code) => self.lock(code),
        }
    }

    /// The stored scope and capability for a resumed journal; the bridge
    /// generation is the live one when it admits, else the journal's.
    fn reload_scope(&mut self) -> Result<(), &'static str> {
        let journal = self.journal.as_ref().ok_or("journal_missing")?;
        let bytes = self.sys.read(Stored::Scope)?.ok_or("scope_missing")?;
        let scope = GatewayScope::parse(&bytes)?;
        if scope.digest() != journal.scope_sha256 {
            return Err("scope_journal_mismatch");
        }
        let capability = match self.sys.read(Stored::Capability)? {
            Some(bytes) => Some(GatewayCapability::parse(&bytes)?),
            None => None,
        };
        let authority = admit_authority(&scope, capability.as_ref(), BUILD_AUTHORITY_POLICY)?;
        let lan = match self.live_generation(&scope) {
            Ok(lan) => lan,
            Err(_) => LanGeneration::parse_key(journal.lan.as_deref().ok_or("lan_unknown")?)?,
        };
        self.build_admitted = self
            .sys
            .kernel_build()
            .ok()
            .is_some_and(|build| kernel_build_admitted(&build).is_ok());
        self.scope = Some(scope);
        self.authority = Some(authority);
        self.lan = Some(lan);
        Ok(())
    }

    fn live_generation(&self, scope: &GatewayScope) -> Result<LanGeneration, &'static str> {
        let view = self.sys.interface(&scope.lan.interface)?;
        let primary = self.sys.primary_interface()?;
        admit_live(scope, view.as_ref(), primary.as_deref())
    }

    // -----------------------------------------------------------------
    // Opt-in

    /// An administrator's opt-in (the caller has verified the
    /// authorization). Every refusal comes before any change.
    pub fn enable(&mut self, scope: &[u8], capability: Option<&[u8]>) -> Result<(), &'static str> {
        if self.state == HelperState::Retiring {
            return Err("gateway_retiring");
        }
        let scope = GatewayScope::parse(scope)?;
        let capability = capability.map(GatewayCapability::parse).transpose()?;
        let authority = admit_authority(&scope, capability.as_ref(), BUILD_AUTHORITY_POLICY)?;
        let build = self.sys.kernel_build()?;
        kernel_build_admitted(&build)?;
        let lan = self.live_generation(&scope)?;
        // Before durable intent: the provider closes and persists its pending
        // opt-in marker before acknowledging Hold. A provider restart between
        // this acknowledgement and the journal write therefore stays closed.
        let request = HeartbeatRequest {
            mode: HeartbeatMode::Hold,
            seq: 0,
            scope_sha256: scope.digest(),
            lan: lan.key(),
        };
        let report = self
            .sys
            .heartbeat(&request, scope.to_file_json().as_bytes())?;
        if report.seq != request.seq || report.gate_open {
            return Err("gateway_hold_not_confirmed");
        }
        self.off_pending = true;
        // No pf/sysctl has changed so far. The baseline is forwarding before
        // the helper's first change; a running gateway keeps its own.
        let baseline = match &self.journal {
            Some(journal) => journal.baseline,
            None => self.sys.forwarding()?,
        };
        // The scope file first: alone it changes nothing (no journal is OFF).
        self.sys
            .write(Stored::Scope, scope.to_file_json().as_bytes())?;
        match &capability {
            Some(_) => self.sys.write(
                Stored::Capability,
                GatewayCapability::render(&scope).as_bytes(),
            )?,
            None => self.sys.remove(Stored::Capability)?,
        }
        let journal = Journal {
            state: JournalState::Closed,
            scope_sha256: scope.digest(),
            authority,
            kernel_build: build,
            baseline,
            pf_token: self.journal.as_ref().and_then(|j| j.pf_token),
            lan: Some(lan.key()),
            tunnel: None,
            rules_sha256: None,
            reason: "opt_in".into(),
            sequence: self.journal.as_ref().map_or(0, |j| j.sequence),
            tamper: self.journal.as_ref().map_or(0, |j| j.tamper),
        };
        self.write_journal(journal)?;
        self.scope = Some(scope);
        self.authority = Some(authority);
        self.lan = Some(lan);
        self.tunnel = None;
        self.build_admitted = true;
        self.last_open_ms = None;
        self.state = HelperState::Closed;
        self.off_pending = false;
        self.enter_closed("opt_in")
    }

    fn write_journal(&mut self, mut journal: Journal) -> Result<(), &'static str> {
        journal.sequence = journal.sequence.wrapping_add(1);
        let bytes = journal.encode()?;
        self.sys.write(Stored::Journal, &bytes)?;
        self.journal = Some(journal);
        Ok(())
    }

    fn update_journal(&mut self, f: impl FnOnce(&mut Journal)) -> Result<(), &'static str> {
        let mut journal = self.journal.clone().ok_or("journal_missing")?;
        f(&mut journal);
        self.write_journal(journal)
    }

    // -----------------------------------------------------------------
    // CLOSED

    fn pf(&mut self, argv: Vec<String>, stdin: Option<&[u8]>) -> Result<PfOutput, &'static str> {
        debug_assert_eq!(argv[0], PFCTL);
        self.sys.pfctl(&argv, stdin)
    }

    fn pf_ok(
        &mut self,
        argv: Vec<String>,
        stdin: Option<&[u8]>,
        code: &'static str,
    ) -> Result<PfOutput, &'static str> {
        let output = self.pf(argv, stdin)?;
        if output.status == 0 {
            Ok(output)
        } else {
            Err(code)
        }
    }

    /// pf enabled with our reference token, taking a new one when ours is
    /// gone (another product ran `pfctl -d`, which invalidates every token).
    fn ensure_pf(&mut self) -> Result<(), &'static str> {
        let info = self.pf_ok(argv_status("info"), None, "pf_info_failed")?;
        let held = match self.journal.as_ref().and_then(|j| j.pf_token) {
            Some(token) => {
                let references =
                    self.pf_ok(argv_status("References"), None, "pf_references_failed")?;
                references_token(&references.stdout, token)
            }
            None => false,
        };
        if held && info_enabled(&info.stdout) {
            return Ok(());
        }
        let enabled = self.pf_ok(argv_enable(), None, "pf_enable_failed")?;
        let token = parse_enable_token(&enabled.stdout)
            .or_else(|| parse_enable_token(&enabled.stderr))
            .ok_or("pf_token_missing")?;
        self.update_journal(|j| j.pf_token = Some(token))
    }

    fn hold_forwarding(&mut self) -> Result<(), &'static str> {
        if self.sys.forwarding()? != Forwarding::OFF {
            self.sys.set_forwarding(Forwarding::OFF)?;
        }
        if self.sys.forwarding()? == Forwarding::OFF {
            Ok(())
        } else {
            Err("forwarding_hold_failed")
        }
    }

    fn kill_states(&mut self) -> Result<(), &'static str> {
        let clients = self
            .scope
            .as_ref()
            .map(|s| s.lan.client_cidrs.clone())
            .unwrap_or_default();
        for cidr in &clients {
            for argv in argv_kill(cidr) {
                self.pf_ok(argv, None, "pf_kill_failed")?;
            }
        }
        Ok(())
    }

    fn readback(&mut self) -> Result<Readback, &'static str> {
        let rules = self
            .pf_ok(argv_show("rules"), None, "pf_readback_failed")?
            .stdout;
        let nat = self
            .pf_ok(argv_show("nat"), None, "pf_readback_failed")?
            .stdout;
        let table_names = self
            .pf_ok(argv_show("Tables"), None, "pf_readback_failed")?
            .stdout;
        let mut tables = Vec::new();
        for name in TABLES {
            if table_names.split_whitespace().any(|listed| listed == name) {
                let shown = self
                    .pf_ok(argv_table(name), None, "pf_readback_failed")?
                    .stdout;
                tables.push((name.to_owned(), shown));
            }
        }
        Ok(Readback {
            rules,
            nat,
            table_names,
            tables,
        })
    }

    fn main_references(&mut self) -> Result<(), &'static str> {
        let rules = self
            .pf_ok(argv_main("rules"), None, "pf_readback_failed")?
            .stdout;
        let nat = self
            .pf_ok(argv_main("nat"), None, "pf_readback_failed")?
            .stdout;
        main_references_com_apple(&rules, &nat)
    }

    fn verify_rendered(&mut self) -> Result<(), &'static str> {
        let rendered = self.rendered.clone().ok_or("render_missing")?;
        let readback = self.readback()?;
        verify(&rendered, &readback).map_err(|mismatch| mismatch.code)
    }

    /// CLOSED first: forwarding 0, pf on with our token, the CLOSED anchor
    /// loaded, client states killed, read back twice, the main ruleset
    /// still evaluating `com.apple/*`, then the journal. On any failure the
    /// anchor is flushed (no stale `route-to` survives) and forwarding
    /// stays held; the next tick retries. The provider Hold is after that
    /// anchor is verified or flushed — the same pf-before-RPC order as
    /// [`Self::lock`]. A reply that misses the gateway XPC deadline is
    /// ignored, so CLOSED stays CLOSED.
    fn enter_closed(&mut self, reason: &'static str) -> Result<(), &'static str> {
        self.state = HelperState::Closed;
        self.tunnel = None;
        self.closed_verified = false;
        self.reason = reason;
        let result = self.try_closed(reason);
        if let Err(code) = result {
            self.reason = code;
            let _ = self.hold_forwarding();
            let _ = self.pf(argv_flush(), None);
            self.rendered = None;
        }
        // pf before any provider RPC. The reply cannot put route-to back:
        // expiry and every other Hold error leave the anchor just committed.
        if let Some((request, scope)) = self.heartbeat_request(HeartbeatMode::Hold) {
            let _ = self.sys.heartbeat(&request, &scope);
        }
        result
    }

    fn try_closed(&mut self, reason: &'static str) -> Result<(), &'static str> {
        self.hold_forwarding()?;
        self.ensure_pf()?;
        let lan = self.lan.clone().ok_or("lan_unknown")?;
        let clients = self
            .scope
            .as_ref()
            .ok_or("scope_missing")?
            .lan
            .client_cidrs
            .clone();
        let closed = render(&lan, &clients, None)?;
        self.pf_ok(argv_load(), Some(closed.text.as_bytes()), "pf_load_failed")?;
        self.rendered = Some(closed.clone());
        self.kill_states()?;
        self.verify_rendered()?;
        self.verify_rendered()?;
        self.main_references()?;
        self.ensure_pf_unchanged()?;
        self.verify_forwarding()?;
        self.update_journal(|j| {
            j.state = JournalState::Closed;
            j.tunnel = None;
            j.lan = Some(lan.key());
            j.rules_sha256 = Some(closed.digest());
            j.reason = reason.into();
        })?;
        self.closed_verified = true;
        Ok(())
    }

    // -----------------------------------------------------------------
    // ADMITTED

    /// The provider-named utun exists with that index, is up and
    /// point-to-point, and carries the tunnel address.
    fn tunnel_matches(&self, tunnel: &TunnelIdentity) -> Result<(), &'static str> {
        tunnel.admitted()?;
        let view = self.sys.tunnel(&tunnel.name)?.ok_or("tunnel_absent")?;
        if view.index != tunnel.index {
            return Err("tunnel_index_mismatch");
        }
        if !view.up || !view.point_to_point {
            return Err("tunnel_not_up_point_to_point");
        }
        if !view.ipv4.contains(&TUNNEL_ADDRESS) {
            return Err("tunnel_address_mismatch");
        }
        if view.mtu != tunnel.mtu {
            return Err("tunnel_mtu_mismatch");
        }
        Ok(())
    }

    fn admit(&mut self, tunnel: TunnelIdentity) -> Result<(), &'static str> {
        if self.state != HelperState::Closed || !self.closed_verified {
            return Err("closed_not_verified");
        }
        if !self.build_admitted {
            return Err("os_build_not_allowlisted");
        }
        self.tunnel_matches(&tunnel)?;
        let lan = self.lan.clone().ok_or("lan_unknown")?;
        let clients = self
            .scope
            .as_ref()
            .ok_or("scope_missing")?
            .lan
            .client_cidrs
            .clone();
        let admitted = render(&lan, &clients, Some(&tunnel))?;
        // Intent first: a crash after this resumes CLOSED.
        self.update_journal(|j| {
            j.state = JournalState::Admitted;
            j.tunnel = Some(tunnel.key());
            j.rules_sha256 = Some(admitted.digest());
            j.reason = "admitting".into();
        })?;
        let text = admitted.text.clone();
        self.rendered = Some(admitted);
        let loaded = self
            .pf_ok(argv_load(), Some(text.as_bytes()), "pf_load_failed")
            .and_then(|_| self.verify_rendered())
            .and_then(|_| self.ensure_pf_unchanged())
            .and_then(|_| self.verify_forwarding());
        if let Err(code) = loaded {
            let _ = self.enter_closed(code);
            return Err(code);
        }
        self.state = HelperState::Admitted;
        self.tunnel = Some(tunnel);
        self.reason = "provider_gate_open";
        Ok(())
    }

    // -----------------------------------------------------------------
    // The periodic tick

    /// One monitor and lease step (every 200 ms, and on every routing
    /// socket event).
    pub fn tick(&mut self) {
        self.ticks = self.ticks.wrapping_add(1);
        match self.state {
            HelperState::Off => {
                if self.off_pending {
                    self.reconcile_off();
                }
                return;
            }
            HelperState::Retiring => {
                let _ = self.continue_opt_out();
                return;
            }
            HelperState::Locked => {
                let _ = self.hold_forwarding();
                return;
            }
            HelperState::Closed | HelperState::Admitted => {}
        }
        // Forwarding: InternetSharing sets it to 1 when sharing starts and
        // other software rewrites it; re-assert at once (D4).
        match self.sys.forwarding() {
            Ok(value) if value == Forwarding::OFF => {}
            _ => {
                self.note_tamper();
                if self.hold_forwarding().is_err() {
                    let _ = self.enter_closed("forwarding_hold_failed");
                    return;
                }
            }
        }
        // A CLOSED that did not verify retries before anything else.
        if self.state == HelperState::Closed && !self.closed_verified {
            let _ = self.enter_closed("closed_retried");
            if !self.closed_verified {
                return;
            }
        }
        // The bridge generation (B-14 A07): any change is CLOSED, and the
        // new generation is rendered CLOSED before it can be admitted.
        if let Some(scope) = self.scope.clone() {
            match self.live_generation(&scope) {
                Ok(lan) if Some(&lan) != self.lan.as_ref() => {
                    self.lan = Some(lan);
                    let _ = self.enter_closed("lan_generation_changed");
                    return;
                }
                Ok(_) => {}
                Err(code) => {
                    if self.state == HelperState::Admitted {
                        let _ = self.enter_closed(code);
                    } else {
                        self.reason = code;
                    }
                    return;
                }
            }
        }
        // The utun: a departure re-renders CLOSED at once (utun numbers
        // are reused; a stale route-to must not outlive AEGIS's utun).
        if let Some(tunnel) = self.tunnel.clone() {
            if let Err(code) = self.tunnel_matches(&tunnel) {
                let _ = self.enter_closed(match code {
                    "tunnel_absent" | "tunnel_index_mismatch" => "tunnel_departed",
                    other => other,
                });
                return;
            }
        }
        // The full pf read-back, about once a second.
        if self.ticks.is_multiple_of(PF_VERIFY_EVERY_TICKS) {
            let checked = self
                .ensure_pf_unchanged()
                .and_then(|()| self.verify_rendered())
                .and_then(|()| self.main_references());
            if let Err(code) = checked {
                self.note_tamper();
                let _ = self.enter_closed(code);
                return;
            }
        }
        // A startup verification is not a cached permit. Re-read immediately
        // before the first Admit heartbeat, including sysctls after pf loads.
        if self.state == HelperState::Closed {
            let checked = self
                .ensure_pf_unchanged()
                .and_then(|()| self.verify_rendered())
                .and_then(|()| self.main_references())
                .and_then(|()| self.verify_forwarding());
            if let Err(code) = checked {
                let _ = self.enter_closed(code);
                return;
            }
        }
        self.heartbeat();
    }

    fn verify_forwarding(&self) -> Result<(), &'static str> {
        if self.sys.forwarding()?.held() {
            Ok(())
        } else {
            Err("selftest_forwarding_enabled")
        }
    }

    /// pf still enabled with our token; a missing token is tamper (the
    /// caller re-renders CLOSED, which takes a new one).
    fn ensure_pf_unchanged(&mut self) -> Result<(), &'static str> {
        let info = self.pf_ok(argv_status("info"), None, "pf_info_failed")?;
        if !info_enabled(&info.stdout) {
            return Err("tamper_pf_disabled");
        }
        let token = self
            .journal
            .as_ref()
            .and_then(|j| j.pf_token)
            .ok_or("pf_token_missing")?;
        let references = self.pf_ok(argv_status("References"), None, "pf_references_failed")?;
        if references_token(&references.stdout, token) {
            Ok(())
        } else {
            Err("tamper_pf_token_released")
        }
    }

    fn note_tamper(&mut self) {
        let _ = self.update_journal(|j| j.tamper = j.tamper.saturating_add(1));
    }

    fn heartbeat_request(&mut self, mode: HeartbeatMode) -> Option<(HeartbeatRequest, Vec<u8>)> {
        let scope = self.scope.as_ref()?;
        let lan = self.lan.as_ref()?;
        self.seq = self.seq.wrapping_add(1);
        Some((
            HeartbeatRequest {
                mode,
                seq: self.seq,
                scope_sha256: scope.digest(),
                lan: lan.key(),
            },
            scope.to_file_json().into_bytes(),
        ))
    }

    fn heartbeat(&mut self) {
        let now = self.sys.now_ms();
        let Some((request, scope)) = self.heartbeat_request(HeartbeatMode::Admit) else {
            return;
        };
        let reply = self.sys.heartbeat(&request, &scope).and_then(|report| {
            if report.seq == request.seq {
                Ok(report)
            } else {
                Err("heartbeat_seq_mismatch")
            }
        });
        match reply {
            Ok(report) if report.gate_open => {
                self.last_open_ms = Some(now);
                let Some(tunnel) = report.tunnel else {
                    return;
                };
                if self.state == HelperState::Admitted && self.tunnel.as_ref() == Some(&tunnel) {
                    return;
                }
                if self.state == HelperState::Admitted {
                    // Another utun: CLOSED first, then admit the new one.
                    if self.enter_closed("tunnel_changed").is_err() {
                        return;
                    }
                }
                if let Err(code) = self.admit(tunnel) {
                    if self.state == HelperState::Closed {
                        self.reason = code;
                    }
                }
            }
            Ok(_) => {
                if self.state == HelperState::Admitted {
                    let _ = self.enter_closed("provider_gate_closed");
                } else if self.closed_verified {
                    self.reason = "provider_gate_closed";
                }
            }
            Err(code) => {
                let stale = self
                    .last_open_ms
                    .is_none_or(|last| now.saturating_sub(last) >= HELPER_TIMEOUT_MS);
                if self.state == HelperState::Admitted && stale {
                    let _ = self.enter_closed("heartbeat_timeout");
                } else if self.state == HelperState::Closed && self.closed_verified {
                    self.reason = code;
                }
            }
        }
    }

    // -----------------------------------------------------------------
    // Lock

    /// An unreadable journal or scope: flush the anchor, hold forwarding,
    /// close the provider gate, and wait for an administrator. The flush
    /// is before either provider RPC, so a hung Hold cannot keep a
    /// `route-to` that named a reused utun.
    fn lock(&mut self, code: &'static str) {
        self.state = HelperState::Locked;
        self.reason = code;
        self.tunnel = None;
        self.rendered = None;
        self.closed_verified = false;
        let _ = self.pf(argv_flush(), None);
        let _ = self.hold_forwarding();
        self.sys.hold_provider();
        if let Some((request, scope)) = self.heartbeat_request(HeartbeatMode::Hold) {
            let _ = self.sys.heartbeat(&request, &scope);
        }
    }

    // -----------------------------------------------------------------
    // Opt-out

    /// An administrator's opt-out (the caller verified the authorization).
    /// OFF is a no-op; otherwise RETIRING is journalled first and every
    /// step after it is idempotent, so a crash resumes it.
    pub fn disable(&mut self) -> Result<(), &'static str> {
        match self.state {
            HelperState::Off => {
                self.reconcile_off();
                return Ok(());
            }
            HelperState::Retiring => {}
            _ => {
                let journal = match self.journal.clone() {
                    Some(journal) => journal,
                    // LOCKED with no readable journal: forwarding is held at
                    // 0 now, so that is the only baseline known.
                    None => Journal {
                        state: JournalState::Retiring,
                        scope_sha256: UNKNOWN_SCOPE.into(),
                        authority: Authority::LocalAdministrator,
                        kernel_build: self.sys.kernel_build().unwrap_or_else(|_| "unknown".into()),
                        baseline: Forwarding::OFF,
                        pf_token: None,
                        lan: None,
                        tunnel: None,
                        rules_sha256: None,
                        reason: "opt_out".into(),
                        sequence: 0,
                        tamper: 0,
                    },
                };
                self.write_journal(Journal {
                    state: JournalState::Retiring,
                    tunnel: None,
                    reason: "opt_out".into(),
                    ..journal
                })?;
                self.state = HelperState::Retiring;
                self.reason = "retiring";
            }
        }
        self.continue_opt_out()
    }

    fn foreign_anchors(&mut self) -> Result<Vec<String>, &'static str> {
        let output = self.pf_ok(
            vec![PFCTL.into(), "-v".into(), "-s".into(), "Anchors".into()],
            None,
            "pf_anchors_failed",
        )?;
        let mut anchors: Vec<String> = output
            .stdout
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && *line != crate::gateway_pf::ANCHOR)
            .map(str::to_owned)
            .collect();
        anchors.sort();
        Ok(anchors)
    }

    fn continue_opt_out(&mut self) -> Result<(), &'static str> {
        let result = self.try_opt_out();
        if let Err(code) = result {
            self.reason = code;
        }
        result
    }

    fn try_opt_out(&mut self) -> Result<(), &'static str> {
        if let Some((request, scope)) = self.heartbeat_request(HeartbeatMode::Hold) {
            let _ = self.sys.heartbeat(&request, &scope);
        }
        if self.anchors_before.is_none() {
            self.anchors_before = Some(self.foreign_anchors()?);
        }
        self.pf_ok(argv_flush(), None, "pf_flush_failed")?;
        self.rendered = None;
        self.tunnel = None;
        self.kill_states()?;
        let journal = self.journal.clone().ok_or("journal_missing")?;
        let restore = restored_forwarding(journal.baseline, self.sys.sharing_active());
        self.sys.set_forwarding(restore)?;
        if self.sys.forwarding()? != restore {
            return Err("forwarding_restore_failed");
        }
        if let Some(token) = journal.pf_token {
            let released = self.pf(argv_release(token), None)?;
            if released.status != 0 {
                // Already released (or invalidated by `pfctl -d`) is done.
                let references =
                    self.pf_ok(argv_status("References"), None, "pf_references_failed")?;
                if references_token(&references.stdout, token) {
                    return Err("pf_release_failed");
                }
            }
            self.update_journal(|j| j.pf_token = None)?;
        }
        let readback = self.readback()?;
        verify_absent(&readback).map_err(|mismatch| mismatch.code)?;
        let after = self.foreign_anchors()?;
        if Some(&after) != self.anchors_before.as_ref() {
            return Err("foreign_anchors_changed");
        }
        self.sys.remove(Stored::Capability)?;
        self.sys.remove(Stored::Scope)?;
        self.sys.remove(Stored::Journal)?;
        self.reset_off();
        self.reconcile_off();
        Ok(())
    }

    fn reconcile_off(&mut self) {
        self.off_pending = self.sys.confirm_off().is_err();
        self.reason = if self.off_pending {
            "provider_off_pending"
        } else {
            "not_enabled"
        };
    }

    /// Back to OFF after a verified opt-out (the system is kept).
    fn reset_off(&mut self) {
        self.state = HelperState::Off;
        self.reason = "not_enabled";
        self.journal = None;
        self.scope = None;
        self.authority = None;
        self.lan = None;
        self.tunnel = None;
        self.rendered = None;
        self.closed_verified = false;
        self.build_admitted = false;
        self.last_open_ms = None;
        self.anchors_before = None;
    }

    // -----------------------------------------------------------------
    // Status

    pub fn status(&self) -> HelperStatus {
        let kernel_build = self.sys.kernel_build().unwrap_or_else(|_| "unknown".into());
        let build_status = match kernel_build_admitted(&kernel_build) {
            Ok(BuildStatus::Candidate) => "candidate",
            Ok(BuildStatus::Tested) => "tested",
            Err(_) => "not_allowlisted",
        };
        let forwarding = self.sys.forwarding().unwrap_or(Forwarding::ON);
        HelperStatus {
            state: self.state.token().into(),
            reason: self.reason.into(),
            scope_sha256: self.scope.as_ref().map(GatewayScope::digest),
            authority: self.authority,
            lan: self.lan.as_ref().map(LanGeneration::key),
            clients: self
                .scope
                .as_ref()
                .map(|s| s.lan.client_cidrs.iter().map(ToString::to_string).collect())
                .unwrap_or_default(),
            tunnel: self.tunnel.as_ref().map(TunnelIdentity::key),
            kernel_build: if kernel_build.is_empty() {
                "unknown".into()
            } else {
                kernel_build
            },
            build_status: build_status.into(),
            forwarding_v4: forwarding.v4.min(1),
            forwarding_v6: forwarding.v6.min(1),
            pf_enabled: self.journal.as_ref().is_some_and(|j| j.pf_token.is_some()),
            tamper: self.journal.as_ref().map_or(0, |j| j.tamper),
            // MAC and port scope can only be enforced by the leak guard on
            // physical members it sees (§5.5, P1-7 unmeasured); none is
            // claimed until that is measured.
            mac_scope_enforceable: false,
        }
    }
}

#[cfg(test)]
#[path = "gateway_helper_tests.rs"]
mod tests;
