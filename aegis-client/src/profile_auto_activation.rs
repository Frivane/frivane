//! The original AUTO worker owns this activation session until a terminal
//! receipt. A JSON request can select a phase, but cannot reconstruct the
//! held stage, installation, manager, or native guardian authority.

use super::{fail, finalize_owned_projection, preflight_owned_projection, PreparedRender, Result};
use crate::profile_auto_guardian::{
    CapturePhase, CaptureReady, GuardDenyLease, GuardianBinding, GuardianRefusal,
};
use crate::profile_auto_launch_service::{LaunchBinding, LaunchOwnerLease, LaunchProof};
use crate::profile_auto_stopped_service::{pid1, InstallLock};
use crate::profile_auto_transaction::finalize_trace::{self as trace, Check, Step};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};

use super::super::{
    durable::{OwnerContinuation, OwnerProductCommitments, Store},
    owner_installed::ProtectedInstalledFacts,
    store_context::RootContext,
    v2_state_reader::PublishedState,
    AutoMode, Phase,
};

const RECOVERY: &str = super::ACTIVATION_RECOVERY_REQUIRED;

fn capture_failure(error: GuardianRefusal) -> String {
    match error.capture_coordinate() {
        Some((reason, source, line)) => {
            format!("{}{reason}:{source}:{line}", super::CAPTURE_FAILURE_PREFIX)
        }
        None => fail(error),
    }
}

pub(super) fn private_unit_name(unit: &str) -> bool {
    unit.strip_prefix("aegis-auto@")
        .and_then(|value| value.strip_suffix(".service"))
        .is_some_and(|value| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

pub(super) struct Session<'a> {
    owner: OwnerContinuation,
    context: RootContext<'a>,
    rendered: PreparedRender,
    started: pid1::OwnedStart,
    launch: Option<LaunchProof>,
    guardian: Option<GuardDenyLease>,
    capture: Option<CaptureReady>,
    terminal_private_unit: String,
}

fn terminal_register(operation: &str, unit: &str, extra: &[&str]) -> Result<()> {
    if !matches!(
        operation,
        "configure" | "recover-incomplete" | "prepare" | "activate" | "commit" | "cleanup"
    ) || !private_unit_name(unit)
        || (operation == "commit") != (extra.len() == 3)
    {
        return Err(super::super::refuse());
    }
    let result = Command::new("/usr/bin/timeout")
        .args([
            "-k",
            "1s",
            "45s",
            "/usr/bin/python3",
            "-I",
            "-B",
            "/usr/local/lib/aegis/helpers/lib/aegis_auto_terminal_register.py",
            operation,
            unit,
        ])
        .args(extra)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(fail)?;
    if !result.success() {
        return Err(super::super::refuse());
    }
    Ok(())
}

fn native_anchor() -> Result<(String, u64)> {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(fail)?;
    let boot = boot.trim();
    if boot.len() != 36 || !boot.is_ascii() {
        return Err(super::super::refuse());
    }
    let netns = std::fs::metadata("/proc/1/ns/net").map_err(fail)?;
    if netns.ino() == 0 {
        return Err(super::super::refuse());
    }
    Ok((boot.to_owned(), netns.ino()))
}

fn mode_name(mode: AutoMode) -> &'static str {
    match mode {
        AutoMode::SocksOnly => "socks-only",
        AutoMode::WideRedirectSafe => "wide-redirect-safe",
        AutoMode::FullWideTun => "full-wide-tun",
    }
}

struct StartAdapter<'a, 'c, 'r> {
    owner: &'a mut OwnerContinuation,
    installed: &'a ProtectedInstalledFacts<'c, 'r>,
    lock: &'a InstallLock,
    guardian: Option<&'a GuardDenyLease>,
    launch: &'a LaunchOwnerLease,
    mode: AutoMode,
    boot: &'a str,
    netns: u64,
    manager: pid1::ManagerIdentity,
    private_unit: String,
}

impl pid1::StartAuthority for StartAdapter<'_, '_, '_> {
    fn requires_terminal_host_source_proof(&self) -> bool {
        self.mode != AutoMode::SocksOnly
    }

    fn admit_pre_marker(
        &self,
        manager: &pid1::ManagerIdentity,
        unit: &pid1::PrivateUnit,
    ) -> std::result::Result<(), &'static str> {
        if manager != &self.manager
            || manager.boot_id() != self.boot
            || manager.netns_identity().1 != self.netns
            || unit.name() != self.private_unit
            || !private_unit_name(unit.name())
        {
            return Err("AUTO PID1 host identity changed");
        }
        self.owner
            .binding(self.lock)
            .map_err(|_| "AUTO original stage owner changed")?;
        self.owner
            .with_pre_marker_effect(self.lock, || self.installed.current().map(|_| ()))
            .map_err(|_| "AUTO installed source changed")?;
        if let Some(guardian) = self.guardian {
            guardian
                .revalidate()
                .map_err(|_| "AUTO native deny lease changed")?;
            if guardian.boot_id() != manager.boot_id()
                || guardian.netns_ino() != manager.netns_identity().1
            {
                return Err("AUTO native deny manager binding changed");
            }
        } else if self.mode != AutoMode::SocksOnly {
            return Err("AUTO wide mode lacks native deny lease");
        }
        self.launch
            .revalidate()
            .map_err(|_| "AUTO launch lease changed")?;
        Ok(())
    }

    fn claim_may_send(
        &mut self,
        manager: &pid1::ManagerIdentity,
        unit: &pid1::PrivateUnit,
    ) -> std::result::Result<(), &'static str> {
        self.admit_pre_marker(manager, unit)?;
        let binding = self
            .owner
            .binding(self.lock)
            .map_err(|_| "AUTO original stage owner changed")?;
        let commitments = self
            .owner
            .with_pre_marker_effect(self.lock, || {
                if let Some(guardian) = self.guardian {
                    OwnerProductCommitments::from_wide_verified(
                        binding,
                        manager,
                        unit,
                        self.installed,
                        self.launch,
                        guardian,
                        self.mode,
                    )
                } else {
                    OwnerProductCommitments::from_socks_verified(
                        binding,
                        manager,
                        unit,
                        self.installed,
                        self.launch,
                    )
                }
            })
            .map_err(|_| "AUTO product commitment refused")?;
        self.owner
            .claim_product_once(self.lock, commitments, self.installed)
            .map_err(|_| "AUTO one-use activation marker requires recovery")
    }

    fn admit_post_marker(
        &self,
        manager: &pid1::ManagerIdentity,
        unit: &pid1::PrivateUnit,
    ) -> std::result::Result<(), &'static str> {
        if manager != &self.manager
            || manager.boot_id() != self.boot
            || manager.netns_identity().1 != self.netns
            || unit.name() != self.private_unit
        {
            return Err("AUTO PID1 identity changed after marker");
        }
        if let Some(guardian) = self.guardian {
            guardian
                .revalidate()
                .map_err(|_| "AUTO native deny lease changed after marker")?;
        }
        self.launch
            .revalidate()
            .map_err(|_| "AUTO launch lease changed after marker")?;
        let outcome = self
            .owner
            .with_owned_effect(self.lock, || self.installed.current().map(|_| ()))
            .map_err(|_| "AUTO installed source changed after marker");
        outcome
    }

    fn record_submitted(
        &mut self,
        job: &pid1::SubmittedJob,
    ) -> std::result::Result<(), &'static str> {
        self.owner
            .record_submitted(self.lock, job)
            .map_err(|_| "AUTO submitted job receipt requires recovery")
    }

    fn record_completed(
        &mut self,
        job: &pid1::CompletedStart,
    ) -> std::result::Result<(), &'static str> {
        self.owner
            .record_completed(self.lock, job)
            .map_err(|_| "AUTO completed job receipt requires recovery")
    }
}

struct StopAdapter<'a, 'r> {
    owner: &'a mut OwnerContinuation,
    context: &'a RootContext<'r>,
    lock: &'a InstallLock,
    guardian: Option<&'a GuardDenyLease>,
}

impl pid1::StopAuthority for StopAdapter<'_, '_> {
    fn admit_compensation(
        &self,
        completed: &pid1::CompletedStart,
    ) -> std::result::Result<(), &'static str> {
        let (job, _) = completed.facts();
        if !private_unit_name(job.unit()) {
            return Err("AUTO stop job no longer owns private unit");
        }
        if let Some(guardian) = self.guardian {
            guardian
                .revalidate()
                .map_err(|_| "AUTO deny changed before compensation")?;
            if guardian.boot_id() != job.manager().boot_id()
                || guardian.netns_ino() != job.manager().netns_identity().1
            {
                return Err("AUTO deny manager binding changed before compensation");
            }
        }
        self.owner
            .verify_inverse_installed(self.lock, self.context)
            .map_err(|_| "AUTO protected compensation context changed")
    }

    fn record_stop_submitted(
        &mut self,
        job: &pid1::SubmittedJob,
    ) -> std::result::Result<(), &'static str> {
        self.owner
            .record_stop_submitted(self.lock, job)
            .map_err(|_| "AUTO submitted stop receipt requires recovery")
    }

    fn record_stop_completed(
        &mut self,
        job: &pid1::CompletedStop,
    ) -> std::result::Result<(), &'static str> {
        self.owner
            .record_stop_completed(self.lock, job)
            .map_err(|_| "AUTO completed stop receipt requires recovery")
    }
}

impl<'a> Session<'a> {
    pub(super) fn start(
        stage_path: &Path,
        lock: &'a InstallLock,
        state: &'a PublishedState,
        begin_capture: bool,
    ) -> Result<Self> {
        let mut step = "stage_reopen";
        let attempt = Self::start_inner(stage_path, lock, state, begin_capture, &mut step);
        if begin_capture {
            attempt.map_err(|error| super::begin_capture_step_error(step, error))
        } else {
            attempt
        }
    }

    fn start_inner(
        stage_path: &Path,
        lock: &'a InstallLock,
        state: &'a PublishedState,
        begin_capture: bool,
        step: &mut &'static str,
    ) -> Result<Self> {
        lock.revalidate().map_err(fail)?;
        let store = Store::reopen_for_worker(stage_path, 0).map_err(|_| RECOVERY.to_owned())?;
        *step = "stage_admit";
        let (stage, mut owner) = store
            .begin_owner_stage_locks()
            .map_err(|_| RECOVERY.to_owned())?
            .admit()
            .map_err(|_| RECOVERY.to_owned())?
            .split()
            .map_err(|_| RECOVERY.to_owned())?;
        if stage.header.phase != Phase::Metadata
            || stage.header.pending.is_some()
            || stage.header.unit_pending.is_some()
            || stage.header.capture_started
            || (begin_capture == (stage.header.mode == AutoMode::SocksOnly))
        {
            return Err(super::super::refuse());
        }
        let mode = stage.header.mode;
        *step = "recipe_restore";
        let rendered = PreparedRender::restore_private_recipe(&stage).map_err(fail)?;
        let context = RootContext::from_stage_with_lock(stage, state, Some(lock), None, None)
            .map_err(fail)?;
        *step = "installed_facts";
        let installed = owner
            .with_pre_marker_effect(lock, || ProtectedInstalledFacts::capture(&context, lock))?;
        *step = "publication_verify";
        owner.with_pre_marker_effect(lock, || {
            let publication =
                crate::profile_auto_runtime_publication::linux::RuntimePublication::new(&context);
            publication.verify_final_runtime_config().map_err(fail)?;
            let view = publication.published_view().map_err(fail)?;
            rendered.verify_published_tree(&view).map_err(fail)
        })?;
        *step = "policy_prepare";
        let transient = owner.with_pre_marker_effect(lock, || {
            super::super::unit_store::transient_policy(&context, lock)
        })?;
        let mut prepared = pid1::prepare_owned(transient).map_err(fail)?;
        *step = "manager_identity";
        let manager = prepared.manager().map_err(fail)?;
        let private_unit = prepared.unit().name().to_owned();
        if !private_unit_name(&private_unit) {
            return Err(super::super::refuse());
        }
        let (boot, netns) = native_anchor()?;
        if manager.boot_id() != boot || manager.netns_identity().1 != netns {
            return Err(super::super::refuse());
        }
        if mode != AutoMode::SocksOnly {
            *step = "terminal_configure";
            terminal_register("configure", &private_unit, &[])?;
            *step = "terminal_recover_incomplete";
            terminal_register("recover-incomplete", &private_unit, &[])?;
            *step = "terminal_prepare";
            terminal_register("prepare", &private_unit, &[])?;
        }
        *step = "guard_handoff";
        let guardian = if mode == AutoMode::SocksOnly {
            None
        } else {
            let binding = owner.binding(lock)?;
            let native = GuardianBinding {
                header_sha256: binding.header_sha256,
                transaction_nonce: binding.transaction_nonce,
                planned_generation: binding.planned_generation,
                boot_id: boot.clone(),
                netns_ino: netns,
                private_unit: private_unit.clone(),
                mode: mode_name(mode).into(),
            };
            let stage_fd = owner.duplicate_stage_fd(lock)?;
            let install_fd = lock.duplicate_held_fd().map_err(fail)?;
            let guard_fd = GuardDenyLease::open_guard_for_handoff().map_err(fail)?;
            Some(GuardDenyLease::acquire(stage_fd, install_fd, guard_fd, native).map_err(fail)?)
        };
        *step = "launch_register";
        let binding = owner.binding(lock)?;
        let launch_binding = LaunchBinding {
            private_unit: prepared.unit(),
            mode: mode_name(mode),
            header_sha256: &binding.header_sha256,
            transaction_nonce: &binding.transaction_nonce,
            planned_generation: &binding.planned_generation,
            boot_id: &boot,
            netns_ino: netns,
        };
        let stage_fd = owner.duplicate_stage_fd(lock)?;
        let install_fd = lock.duplicate_held_fd().map_err(fail)?;
        let actor_fd = prepared.duplicate_launch_fd().map_err(fail)?;
        let launch = LaunchOwnerLease::register(
            &launch_binding,
            stage_fd.as_raw_fd(),
            install_fd.as_raw_fd(),
            actor_fd,
        )
        .map_err(fail)?;
        *step = "pid1_start";
        let started = {
            let mut authority = StartAdapter {
                owner: &mut owner,
                installed: &installed,
                lock,
                guardian: guardian.as_ref(),
                launch: &launch,
                mode,
                boot: &boot,
                netns,
                manager,
                private_unit: private_unit.clone(),
            };
            prepared.start(&mut authority)?
        };
        // Building the session is pure; it only lets the accepted-start
        // driver own the exact inverse. Effects and order are unchanged.
        let session = Self {
            owner,
            context,
            rendered,
            started,
            launch: None,
            guardian,
            capture: None,
            terminal_private_unit: private_unit,
        };
        let LiveStart { mut session, .. } = finish_accepted_start(
            LiveStart {
                session,
                lease: Some(launch),
                lock,
            },
            step,
        )?;
        if session.guardian.is_some() {
            let name = mode_name(mode);
            *step = "capture_precheck";
            let proof = (|| -> Result<()> {
                let guard = session.guardian.as_mut().ok_or_else(super::super::refuse)?;
                guard.revalidate().map_err(fail)?;
                *step = "capture_ready";
                guard
                    .capture_ready(&mut session.started, name, &mut session.capture)
                    .map_err(capture_failure)?;
                *step = "capture_revalidate";
                session
                    .capture
                    .as_ref()
                    .ok_or_else(super::super::refuse)?
                    .revalidate(guard, &mut session.started, CapturePhase::BeginCapture)
                    .map_err(fail)?;
                Ok(())
            })();
            if proof.is_ok() {
                *step = "capture_mark";
            }
            let mark = match proof {
                Ok(()) => session.owner.with_owned_effect(lock, || {
                    let mut stage = session.context.stage_cell().borrow_mut();
                    if stage.header.phase != Phase::Metadata || stage.header.capture_started {
                        return Err(super::super::refuse());
                    }
                    stage.header.capture_started = true;
                    stage.persist_header()
                }),
                Err(error) => Err(error),
            };
            match mark {
                Ok(()) => (),
                Err(error) => {
                    session.compensate_formatter_failure(lock)?;
                    return Err(error);
                }
            }
        }
        if session.guardian.is_some() {
            *step = "terminal_activate";
            if terminal_register("activate", &session.terminal_private_unit, &[]).is_err() {
                session.compensate_formatter_failure(lock)?;
                return Err(RECOVERY.to_owned());
            }
        }
        Ok(session)
    }

    pub(super) fn finalize(self, lock: &InstallLock) -> Result<()> {
        drive_finalize(LiveFinalize {
            session: self,
            lock,
        })
    }

    fn compensate_formatter_failure(self, lock: &InstallLock) -> Result<()> {
        let Self {
            mut owner,
            context,
            started,
            mut guardian,
            capture,
            terminal_private_unit,
            launch: _launch,
            ..
        } = self;
        trace::check(Check::InverseBeginPostterminal);
        owner
            .begin_postterminal_inverse(lock)
            .map_err(|_| RECOVERY.to_owned())?;
        trace::check(Check::InverseStopOwned);
        let completed = {
            let mut stop = StopAdapter {
                owner: &mut owner,
                context: &context,
                lock,
                guardian: guardian.as_ref(),
            };
            started
                .stop_owned(&mut stop)
                .map_err(|_| RECOVERY.to_owned())?
        };
        let final_result = if let Some(guardian) = guardian.as_mut() {
            trace::check(Check::InverseGuardianComplete);
            let mut inverse = guardian
                .complete_compensated_failure(&completed, capture.as_ref())
                .map_err(fail)?;
            trace::check(Check::InverseTerminalRecord);
            owner.terminal_compensated_failure_wide(lock, guardian, &mut inverse)
        } else {
            trace::check(Check::InverseTerminalRecord);
            owner.terminal_compensated_failure_socks(lock)
        };
        if guardian.is_some() {
            trace::check(Check::InverseCleanup);
            terminal_register("cleanup", &terminal_private_unit, &[])?;
        }
        if final_result.is_err() {
            trace::check(Check::InverseTerminalRecord);
        }
        final_result
    }

    pub(super) fn compensate_abandon(self, lock: &InstallLock) -> Result<()> {
        self.compensate_formatter_failure(lock)
    }
}

/// The two start steps after PID1 accepted the private job, in their exact
/// order (review P2 on 0b9b14ba). Production uses `LiveStart`.
pub(super) trait AcceptedStart: Sized {
    fn prove(&mut self) -> Result<()>;
    fn proved(&self) -> bool;
    fn record(&mut self) -> Result<()>;
    fn compensate(self) -> Result<()>;
}

pub(super) fn finish_accepted_start<S: AcceptedStart>(
    session: S,
    step: &mut &'static str,
) -> Result<S> {
    *step = "launch_prove";
    let session = accepted_start_step(session, Step::StartLaunchProve, S::prove, S::compensate)?;
    *step = "launch_record";
    if !session.proved() {
        return Err(super::super::refuse());
    }
    accepted_start_step(session, Step::StartLaunchRecord, S::record, S::compensate)
}

struct LiveStart<'a, 'l> {
    session: Session<'a>,
    lease: Option<LaunchOwnerLease>,
    lock: &'l InstallLock,
}

impl AcceptedStart for LiveStart<'_, '_> {
    fn prove(&mut self) -> Result<()> {
        let lease = self.lease.take().ok_or_else(super::super::refuse)?;
        let proof = lease
            .prove(self.session.started.completed())
            .map_err(fail)?;
        self.session.launch = Some(proof);
        Ok(())
    }
    fn proved(&self) -> bool {
        self.session.launch.is_some()
    }
    fn record(&mut self) -> Result<()> {
        let launch = self
            .session
            .launch
            .as_ref()
            .ok_or_else(super::super::refuse)?;
        self.session.owner.record_launch_consumed(self.lock, launch)
    }
    fn compensate(self) -> Result<()> {
        self.session.compensate_formatter_failure(self.lock)
    }
}

/// After PID1 accepted the private job, one more start step either succeeds
/// or its refusal is traced as the primary event of `step` and only then the
/// existing exact inverse runs inside its own `inverse` step (same
/// failure_id). The result is the inverse's own error or RECOVERY, exactly as
/// before (review P2 on 0b9b14ba).
pub(super) fn accepted_start_step<S>(
    mut session: S,
    step: Step,
    attempt: impl FnOnce(&mut S) -> Result<()>,
    compensate: impl FnOnce(S) -> Result<()>,
) -> Result<S> {
    match trace::step(step, || attempt(&mut session)) {
        Ok(()) => Ok(session),
        Err(_) => {
            trace::step(Step::Inverse, || compensate(session))?;
            Err(RECOVERY.to_owned())
        }
    }
}

/// The exact finalize order (CHG-2026-11-15-AUTOFIN-DIAG). Production uses
/// `LiveFinalize` over the held session; tests substitute single failures.
/// Every step and the inverse are traced; the first refusal is recorded as
/// the primary event before compensation begins.
pub(super) trait FinalizeSteps {
    fn wide(&self) -> bool;
    fn l1(&mut self) -> Result<()>;
    fn p0(&mut self) -> Result<()>;
    fn g1(&mut self) -> Result<()>;
    fn c1(&mut self) -> Result<()>;
    fn w(&mut self) -> Result<()>;
    fn l2(&mut self) -> Result<()>;
    fn c2(&mut self) -> Result<()>;
    fn terminal(&mut self) -> Result<()>;
    fn compensate(self) -> Result<()>;
}

pub(super) fn drive_finalize<S: FinalizeSteps>(mut steps: S) -> Result<()> {
    let attempt = (|| -> Result<()> {
        trace::step(Step::L1LaunchRevalidate, || steps.l1())?;
        if steps.wide() {
            trace::step(Step::P0PreflightProjection, || steps.p0())?;
            trace::step(Step::G1GuardianRevalidate, || steps.g1())?;
            trace::step(Step::C1CaptureRevalidate, || steps.c1())?;
        }
        trace::step(Step::WOwnedProjection, || steps.w())?;
        trace::step(Step::L2LaunchRevalidate, || steps.l2())?;
        if steps.wide() {
            trace::step(Step::C2CaptureRevalidate, || steps.c2())?;
        }
        trace::step(Step::TerminalSuccess, || steps.terminal())
    })();
    match attempt {
        Ok(()) => Ok(()),
        Err(error) => {
            // Once PID1 accepted the private job, even a projection or
            // terminal receipt failure must attempt the exact inverse.
            // An uncertain inverse leaves sticky recovery markers.
            trace::step(Step::Inverse, || steps.compensate())?;
            Err(error)
        }
    }
}

/// W inside the owner scope: the post-scope check is entered only after the
/// owned projection itself succeeded.
fn scoped_w_effect(effect: impl FnOnce() -> Result<()>) -> Result<()> {
    let result = effect();
    if result.is_ok() {
        trace::check(Check::OwnerScopePost);
    }
    result
}

struct LiveFinalize<'a, 'l> {
    session: Session<'a>,
    lock: &'l InstallLock,
}

impl FinalizeSteps for LiveFinalize<'_, '_> {
    fn wide(&self) -> bool {
        self.session.guardian.is_some()
    }
    fn l1(&mut self) -> Result<()> {
        self.session
            .launch
            .as_ref()
            .ok_or_else(super::super::refuse)?
            .revalidate()
            .map_err(fail)
    }
    fn p0(&mut self) -> Result<()> {
        let session = &mut self.session;
        session.owner.with_owned_effect(self.lock, || {
            preflight_owned_projection(&session.context, &session.rendered)
        })
    }
    fn g1(&mut self) -> Result<()> {
        self.session
            .guardian
            .as_ref()
            .ok_or_else(super::super::refuse)?
            .revalidate()
            .map_err(fail)
    }
    fn c1(&mut self) -> Result<()> {
        let session = &mut self.session;
        let guardian = session.guardian.as_ref().ok_or_else(super::super::refuse)?;
        session
            .capture
            .as_ref()
            .ok_or_else(super::super::refuse)?
            .revalidate(
                guardian,
                &mut session.started,
                CapturePhase::FinalizePreProjection,
            )
            .map_err(fail)
    }
    fn w(&mut self) -> Result<()> {
        let session = &mut self.session;
        let lock = self.lock;
        trace::check(Check::OwnerScopePre);
        session.owner.with_owned_effect(lock, || {
            scoped_w_effect(|| {
                finalize_owned_projection(
                    &session.context,
                    &mut session.rendered,
                    lock,
                    &mut session.started,
                )
            })
        })
    }
    fn l2(&mut self) -> Result<()> {
        self.l1()
    }
    fn c2(&mut self) -> Result<()> {
        let session = &mut self.session;
        let guardian = session.guardian.as_ref().ok_or_else(super::super::refuse)?;
        session
            .capture
            .as_ref()
            .ok_or_else(super::super::refuse)?
            .revalidate(
                guardian,
                &mut session.started,
                CapturePhase::FinalizePostProjection,
            )
            .map_err(fail)
    }
    fn terminal(&mut self) -> Result<()> {
        let session = &mut self.session;
        if let Some(guardian) = session.guardian.as_mut() {
            let capture = session.capture.as_ref().ok_or_else(super::super::refuse)?;
            let launch = session.launch.as_mut().ok_or_else(super::super::refuse)?;
            session.owner.terminal_success_wide(
                self.lock,
                guardian,
                launch,
                capture,
                &mut session.started,
            )
        } else {
            let launch = session.launch.as_mut().ok_or_else(super::super::refuse)?;
            session.owner.terminal_success_socks(self.lock, launch)
        }
    }
    fn compensate(self) -> Result<()> {
        self.session.compensate_formatter_failure(self.lock)
    }
}

#[cfg(test)]
mod capture_failure_tests {
    use super::{capture_failure, GuardianRefusal};

    #[test]
    fn only_authenticated_capture_coordinates_survive_error_conversion() {
        let value = capture_failure(GuardianRefusal::CaptureFailed {
            reason: "os_error",
            source: "endpoint",
            line: 412,
        });
        assert_eq!(
            value,
            "AUTO authenticated capture refusal:os_error:endpoint:412"
        );
        assert_eq!(
            capture_failure(GuardianRefusal::Untrusted),
            super::super::super::refuse()
        );
    }
}

#[cfg(test)]
mod finalize_trace_tests {
    //! The production finalize order and its trace, driven with one injected
    //! refusal at a time (CHG-2026-11-15-AUTOFIN-DIAG). No PID1, guardian or
    //! root: `drive_finalize`, `scoped_w_effect`, the backend
    //! `drive_owned_projection` and `finish_accepted_start` are the functions
    //! production uses; only the step bodies and the owner-scope pre/post
    //! refusals (`with_owned_effect` needs a real Store) are modeled.
    use super::super::{drive_owned_projection, OwnedProjectionSteps};
    use super::{drive_finalize, scoped_w_effect, trace, Check, FinalizeSteps, Result, RECOVERY};
    use std::cell::RefCell;
    use std::rc::Rc;

    fn refuse() -> String {
        super::super::super::refuse()
    }

    struct Fake {
        wide: bool,
        fail: Option<&'static str>,
        compensation_fails: bool,
        log: Rc<RefCell<Vec<&'static str>>>,
    }

    impl Fake {
        fn run(&self, name: &'static str, check: Check) -> Result<()> {
            self.log.borrow_mut().push(name);
            trace::check(check);
            if self.fail == Some(name) {
                Err(refuse())
            } else {
                Ok(())
            }
        }
    }

    impl OwnedProjectionSteps for Fake {
        fn owned_start(&mut self) -> Result<()> {
            self.run("w_owned_start", Check::Step)
        }
        fn observe(&mut self) -> Result<()> {
            self.run("active_observe", Check::PolicyNamespace)
        }
        fn admit_start(&mut self) -> Result<()> {
            self.run("active_admit_start", Check::ActiveAdmitStart)
        }
        fn phase(&mut self) -> Result<()> {
            self.run("w_phase", Check::WPhaseHeader)
        }
        fn projection(&mut self) -> Result<()> {
            self.run("projection_finalize", Check::ProjectionIntent)
        }
        fn active_post(&mut self) -> Result<()> {
            self.run("active_post", Check::ProcCmdline)
        }
        fn owned_start_post(&mut self) -> Result<()> {
            self.run("w_owned_start_post", Check::Step)
        }
        fn admit_start_post(&mut self) -> Result<()> {
            self.run("active_admit_start_post", Check::ActiveAdmitStart)
        }
        fn evidence(&mut self) -> Result<()> {
            self.run("active_evidence", Check::EvidenceWrite)
        }
        fn render_recipe(&mut self) -> Result<()> {
            self.run("render_recipe", Check::RecipeWidePath)
        }
        fn finalized_header(&mut self) -> Result<()> {
            self.run("finalized_header", Check::HeaderPersist)
        }
    }

    impl FinalizeSteps for Fake {
        fn wide(&self) -> bool {
            self.wide
        }
        fn l1(&mut self) -> Result<()> {
            self.run("l1", Check::LaunchSend)
        }
        fn p0(&mut self) -> Result<()> {
            self.run("p0", Check::ProjectionSource)
        }
        fn g1(&mut self) -> Result<()> {
            self.run("g1", Check::LeasePidfd)
        }
        fn c1(&mut self) -> Result<()> {
            self.run("c1", Check::CaptureReply)
        }
        fn w(&mut self) -> Result<()> {
            // LiveFinalize::w: OwnerScopePre, with_owned_effect (modeled),
            // the production W driver and post-scope marker.
            trace::check(Check::OwnerScopePre);
            if self.fail == Some("owner_scope_pre") {
                return Err(refuse());
            }
            scoped_w_effect(|| drive_owned_projection(self))?;
            if self.fail == Some("owner_scope_post") {
                return Err(refuse());
            }
            Ok(())
        }
        fn l2(&mut self) -> Result<()> {
            self.run("l2", Check::LaunchProofMatch)
        }
        fn c2(&mut self) -> Result<()> {
            self.run("c2", Check::CaptureStartPost)
        }
        fn terminal(&mut self) -> Result<()> {
            self.run("terminal", Check::TerminalPersist)
        }
        fn compensate(self) -> Result<()> {
            self.log.borrow_mut().push("compensate");
            trace::check(Check::InverseStopOwned);
            if self.compensation_fails {
                Err(RECOVERY.to_owned())
            } else {
                Ok(())
            }
        }
    }

    fn drive(
        wide: bool,
        fail: Option<&'static str>,
        compensation_fails: bool,
    ) -> (Result<()>, Vec<serde_json::Value>, Vec<&'static str>) {
        trace::take_events();
        let log = Rc::new(RefCell::new(Vec::new()));
        let fake = Fake {
            wide,
            fail,
            compensation_fails,
            log: log.clone(),
        };
        let result = trace::operation(None, || drive_finalize(fake));
        let events = trace::take_events();
        let calls = log.borrow().clone();
        (result, events, calls)
    }

    // (injected failure, primary step, primary check)
    const POINTS: &[(&str, &str, &str)] = &[
        ("l1", "l1_launch_revalidate", "launch_send"),
        ("p0", "p0_preflight_projection", "projection_source"),
        ("g1", "g1_guardian_revalidate", "lease_pidfd"),
        ("c1", "c1_capture_revalidate", "capture_reply"),
        ("owner_scope_pre", "w_owned_projection", "owner_scope_pre"),
        ("w_owned_start", "w_owned_start", "step"),
        ("active_observe", "active_observe", "policy_namespace"),
        (
            "active_admit_start",
            "active_admit_start",
            "active_admit_start",
        ),
        ("w_phase", "w_phase", "w_phase_header"),
        (
            "projection_finalize",
            "projection_finalize",
            "projection_intent",
        ),
        ("active_post", "active_post", "proc_cmdline"),
        ("w_owned_start_post", "w_owned_start_post", "step"),
        (
            "active_admit_start_post",
            "active_admit_start_post",
            "active_admit_start",
        ),
        ("active_evidence", "active_evidence", "evidence_write"),
        ("render_recipe", "render_recipe", "recipe_wide_path"),
        ("finalized_header", "finalized_header", "header_persist"),
        ("owner_scope_post", "w_owned_projection", "owner_scope_post"),
        ("l2", "l2_launch_revalidate", "launch_proof_match"),
        ("c2", "c2_capture_revalidate", "capture_start_post"),
        ("terminal", "terminal_success", "terminal_persist"),
    ];

    #[test]
    fn each_refusal_has_one_primary_with_its_check_before_compensation() {
        for (fail, step, check) in POINTS {
            for compensation_fails in [false, true] {
                let (result, events, calls) = drive(true, Some(fail), compensation_fails);
                let label = format!("{fail} compensation_fails={compensation_fails}");
                // Existing semantics: the original error, unless the exact
                // inverse itself failed.
                let expected = if compensation_fails {
                    RECOVERY.to_owned()
                } else {
                    refuse()
                };
                assert_eq!(result.unwrap_err(), expected, "{label}");
                assert_eq!(calls.last(), Some(&"compensate"), "{label}");
                assert_eq!(
                    calls.iter().filter(|c| **c == "compensate").count(),
                    1,
                    "{label}"
                );
                let primary: Vec<_> = events.iter().filter(|e| e["primary"] == true).collect();
                assert_eq!(primary.len(), 1, "{label}");
                assert_eq!(primary[0]["step"], *step, "{label}");
                assert_eq!(primary[0]["check"], *check, "{label}");
                assert_eq!(primary[0]["edge"], "refused", "{label}");
                let failure = primary[0]["failure_id"].as_str().unwrap();
                assert_eq!(failure.len(), 16, "{label}");
                let position = |predicate: &dyn Fn(&serde_json::Value) -> bool| {
                    events.iter().position(predicate).unwrap()
                };
                let primary_at = position(&|e| e["primary"] == true);
                let inverse_at = position(&|e| e["step"] == "inverse" && e["edge"] == "begin");
                assert!(primary_at < inverse_at, "{label}");
                // Nothing after the refusal began before the inverse.
                let after = events[primary_at + 1..inverse_at]
                    .iter()
                    .all(|e| e["edge"] == "refused" && e["primary"] == false);
                assert!(after, "{label}");
                // Every later event names the same failure.
                for event in &events[primary_at..] {
                    assert_eq!(event["failure_id"], failure, "{label}");
                }
                let inverse_end = events
                    .iter()
                    .filter(|e| e["step"] == "inverse" && e["edge"] != "begin")
                    .collect::<Vec<_>>();
                assert_eq!(inverse_end.len(), 1, "{label}");
                if compensation_fails {
                    assert_eq!(inverse_end[0]["edge"], "refused", "{label}");
                    assert_eq!(inverse_end[0]["primary"], false, "{label}");
                    assert_eq!(inverse_end[0]["check"], "inverse_stop_owned", "{label}");
                    assert_eq!(inverse_end[0]["class"], "recovery_required", "{label}");
                } else {
                    assert_eq!(inverse_end[0]["edge"], "ok", "{label}");
                }
                // The root finalize event closes the operation as non-primary.
                let root = events.last().unwrap();
                assert_eq!(root["step"], "finalize", "{label}");
                assert_eq!(root["edge"], "refused", "{label}");
                assert_eq!(root["primary"], false, "{label}");
                let last = trace::take_last_primary().unwrap();
                assert_eq!(last.step.label(), *step, "{label}");
                assert_eq!(last.check.label(), *check, "{label}");
                assert_eq!(last.failure_id, failure, "{label}");
            }
        }
    }

    #[test]
    fn success_and_socks_order_are_unchanged_and_carry_no_failure() {
        let (result, events, calls) = drive(true, None, false);
        assert!(result.is_ok());
        assert_eq!(
            calls,
            [
                "l1",
                "p0",
                "g1",
                "c1",
                "w_owned_start",
                "active_observe",
                "active_admit_start",
                "w_phase",
                "projection_finalize",
                "active_post",
                "w_owned_start_post",
                "active_admit_start_post",
                "active_evidence",
                "render_recipe",
                "finalized_header",
                "l2",
                "c2",
                "terminal"
            ]
        );
        assert!(events
            .iter()
            .all(|e| e["edge"] != "refused" && e["failure_id"] == ""));
        assert!(trace::take_last_primary().is_none());
        let (result, events, calls) = drive(false, None, false);
        assert!(result.is_ok());
        for skipped in ["p0", "g1", "c1", "c2"] {
            assert!(!calls.contains(&skipped));
        }
        for step in [
            "p0_preflight_projection",
            "g1_guardian_revalidate",
            "c1_capture_revalidate",
            "c2_capture_revalidate",
        ] {
            assert!(!events.iter().any(|e| e["step"] == step));
        }
        let (result, _, calls) = drive(false, Some("l2"), false);
        assert!(result.is_err());
        assert_eq!(calls.last(), Some(&"compensate"));
        assert!(!calls.contains(&"terminal"));
    }
}

#[cfg(test)]
mod accepted_start_tests {
    //! Review P2 (0b9b14ba): a refusal after PID1 accepted the private job in
    //! a SOCKS `finalize` (Session::start inside `session_start`) is the
    //! primary event of its own step before the exact inverse, which runs in
    //! its own `inverse` step with the same failure_id. `finish_accepted_start`
    //! is the production driver; only the step bodies are modeled.
    use super::{finish_accepted_start, trace, AcceptedStart, Check, Result, Step, RECOVERY};
    use std::cell::RefCell;
    use std::rc::Rc;

    fn refuse() -> String {
        super::super::super::refuse()
    }

    struct FakeStart {
        fail: Option<&'static str>,
        compensation_fails: bool,
        proved: bool,
        log: Rc<RefCell<Vec<&'static str>>>,
    }

    impl AcceptedStart for FakeStart {
        fn prove(&mut self) -> Result<()> {
            self.log.borrow_mut().push("prove");
            trace::check(Check::LaunchHeldMatch);
            if self.fail == Some("prove") {
                return Err(refuse());
            }
            self.proved = true;
            Ok(())
        }
        fn proved(&self) -> bool {
            self.proved
        }
        fn record(&mut self) -> Result<()> {
            self.log.borrow_mut().push("record");
            if self.fail == Some("record") {
                Err(refuse())
            } else {
                Ok(())
            }
        }
        fn compensate(self) -> Result<()> {
            self.log.borrow_mut().push("compensate");
            // The real inverse enters its own checks; they must stay in the
            // inverse frame and never rename the original refusal.
            trace::check(Check::InverseBeginPostterminal);
            trace::check(Check::InverseStopOwned);
            if self.compensation_fails {
                Err(RECOVERY.to_owned())
            } else {
                Ok(())
            }
        }
    }

    fn drive(
        fail: Option<&'static str>,
        compensation_fails: bool,
    ) -> (
        Result<()>,
        Vec<serde_json::Value>,
        Vec<&'static str>,
        &'static str,
    ) {
        trace::take_events();
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut coordinate = "stage_reopen";
        let result = trace::operation(None, || {
            trace::step(Step::SessionStart, || {
                // An earlier start check in the outer frame.
                trace::check(Check::PolicyLock);
                finish_accepted_start(
                    FakeStart {
                        fail,
                        compensation_fails,
                        proved: false,
                        log: log.clone(),
                    },
                    &mut coordinate,
                )
                .map(|_| ())
            })
        });
        let events = trace::take_events();
        let calls = log.borrow().clone();
        (result, events, calls, coordinate)
    }

    #[test]
    fn accepted_start_refusal_is_primary_before_its_own_inverse() {
        for (fail, step, check, coordinate) in [
            (
                "prove",
                "start_launch_prove",
                "launch_held_match",
                "launch_prove",
            ),
            ("record", "start_launch_record", "step", "launch_record"),
        ] {
            for compensation_fails in [false, true] {
                let label = format!("{fail} compensation_fails={compensation_fails}");
                let (result, events, calls, seen) = drive(Some(fail), compensation_fails);
                // Effects unchanged: the inverse runs exactly once after the
                // refusal; the result is RECOVERY or the inverse's own error.
                assert_eq!(result.unwrap_err(), RECOVERY, "{label}");
                assert_eq!(calls.last(), Some(&"compensate"), "{label}");
                assert_eq!(calls.iter().filter(|c| **c == "compensate").count(), 1);
                assert_eq!(seen, coordinate, "{label}");
                let primary: Vec<_> = events.iter().filter(|e| e["primary"] == true).collect();
                assert_eq!(primary.len(), 1, "{label}");
                assert_eq!(primary[0]["step"], step, "{label}");
                assert_eq!(primary[0]["check"], check, "{label}");
                let failure = primary[0]["failure_id"].as_str().unwrap().to_owned();
                let at = |step: &str, edge: &str| {
                    events
                        .iter()
                        .position(|e| e["step"] == step && e["edge"] == edge)
                        .unwrap()
                };
                let primary_at = events.iter().position(|e| e["primary"] == true).unwrap();
                assert!(primary_at < at("inverse", "begin"), "{label}");
                let end = if compensation_fails { "refused" } else { "ok" };
                let inverse = &events[at("inverse", end)];
                assert_eq!(inverse["failure_id"], failure.as_str(), "{label}");
                assert_eq!(inverse["primary"], false, "{label}");
                if compensation_fails {
                    assert_eq!(inverse["check"], "inverse_stop_owned", "{label}");
                }
                let outer = &events[at("session_start", "refused")];
                assert_eq!(outer["primary"], false, "{label}");
                // The outer start frame keeps its own last check.
                assert_eq!(outer["check"], "policy_lock", "{label}");
                assert_eq!(outer["failure_id"], failure.as_str(), "{label}");
                let last = trace::take_last_primary().unwrap();
                assert_eq!(last.step.label(), step, "{label}");
                assert_eq!(last.check.label(), check, "{label}");
            }
        }
    }

    #[test]
    fn accepted_start_success_keeps_order_and_no_inverse() {
        let (result, events, calls, seen) = drive(None, false);
        assert!(result.is_ok());
        assert_eq!(calls, ["prove", "record"]);
        assert_eq!(seen, "launch_record");
        assert!(!events.iter().any(|e| e["step"] == "inverse"));
        assert!(events.iter().all(|e| e["edge"] != "refused"));
        assert!(trace::take_last_primary().is_none());
    }
}
