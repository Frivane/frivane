//! One Connect renewal step while disconnected, without a session capture.
//! Admission and provider starts share one mutex. A start cancels the step
//! and waits a bounded time for its Store lease; timeout keeps Connect's
//! existing custody refusal. No timer or retry belongs to this module.
use crate::{
    app_group::{CapturedRenewalInputs, PROVIDER_APP_GROUP},
    identity_renewal::{self, RenewalHandle, Step},
    provider_xpc::RenewReport,
    relay_socket,
    session_rebuild::Refusal,
};
use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex, OnceLock, PoisonError,
    },
    time::Duration,
};

const JOIN_BOUND: Duration = Duration::from_secs(2);
static GATE: OnceLock<Arc<Gate>> = OnceLock::new();

fn gate() -> &'static Arc<Gate> {
    GATE.get_or_init(|| Arc::new(Gate::new()))
}

#[derive(Default)]
struct State {
    starts: usize,
    flight: Option<Arc<Flight>>,
}

#[derive(Default)]
struct Flight {
    stop: AtomicBool,
    done: Mutex<bool>,
    joined: Condvar,
}

struct Gate(Mutex<State>);

impl Gate {
    const fn new() -> Self {
        Self(Mutex::new(State {
            starts: 0,
            flight: None,
        }))
    }

    fn reserve(
        self: &Arc<Self>,
        epoch: impl FnOnce() -> bool,
        guarded: impl FnOnce() -> bool,
    ) -> Result<Idle, &'static str> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.starts != 0 || epoch() {
            return Err("epoch_active");
        }
        if guarded() {
            return Err("guarded");
        }
        if state.flight.is_some() {
            return Err("busy");
        }
        let flight = Arc::new(Flight::default());
        state.flight = Some(flight.clone());
        Ok(Idle {
            gate: self.clone(),
            flight,
        })
    }

    fn launch(
        self: &Arc<Self>,
        epoch: impl FnOnce() -> bool,
        guarded: impl FnOnce() -> bool,
        identity_present: bool,
        job: impl FnOnce(&AtomicBool) + Send + 'static,
    ) -> &'static str {
        let idle = match self.reserve(epoch, guarded) {
            Ok(idle) => idle,
            Err(code) => return code,
        };
        if !identity_present {
            return "no_identity";
        }
        match std::thread::Builder::new()
            .name("idle-renewal".into())
            .spawn(move || {
                job(&idle.flight.stop);
                // The job has released its Store before admission is reopened.
                drop(idle);
            }) {
            Ok(_) => "idle_renew_started",
            Err(_) => "worker_unavailable",
        }
    }

    fn start(self: &Arc<Self>, bound: Duration) -> Starting {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.starts += 1;
        let flight = state.flight.clone();
        if let Some(flight) = &flight {
            flight.stop.store(true, Ordering::Release);
        }
        drop(state);
        if let Some(flight) = flight {
            let done = flight.done.lock().unwrap_or_else(PoisonError::into_inner);
            // One bounded join; timeout falls through to normal Connect.
            drop(flight.joined.wait_timeout_while(done, bound, |done| !*done));
        }
        Starting { gate: self.clone() }
    }

    fn stop(&self) {
        let state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(flight) = &state.flight {
            flight.stop.store(true, Ordering::Release);
        }
    }
}

struct Idle {
    gate: Arc<Gate>,
    flight: Arc<Flight>,
}

impl Drop for Idle {
    fn drop(&mut self) {
        let mut state = self.gate.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.flight = None;
        *self
            .flight
            .done
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = true;
        self.flight.joined.notify_all();
    }
}

/// Held throughout provider construction, including its epoch publication.
pub(crate) struct Starting {
    gate: Arc<Gate>,
}
impl Drop for Starting {
    fn drop(&mut self) {
        self.gate
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .starts -= 1;
    }
}

pub(crate) fn provider_start() -> Starting {
    gate().start(JOIN_BOUND)
}

pub(crate) fn provider_stop() {
    aegis_client::connection::stopped();
    gate().stop();
}

/// No identity authorization: peer pinning is the ordinary provider XPC gate.
/// Reservation happens before spawning, so two requests cannot enqueue steps.
pub(crate) fn request(identity_present: bool) -> RenewReport {
    let outcome = gate().launch(
        identity_renewal::epoch_active,
        identity_renewal::guarding,
        identity_present,
        step,
    );
    RenewReport {
        outcome: outcome.into(),
    }
}

fn step(stop: &AtomicBool) {
    objc2::rc::autoreleasepool(|_| {
        let renewal = RenewalHandle::process();
        let stopping = || stop.load(Ordering::Acquire) || identity_renewal::guarding();
        let _ = run(
            &Step {
                renewal: &renewal,
                interface: &relay_socket::resolve_relay_interface,
                stop: &stopping,
                #[cfg(test)]
                bound: None,
            },
            || CapturedRenewalInputs::capture_claim(PROVIDER_APP_GROUP),
        );
    });
}

fn run(
    step: &Step<'_>,
    capture: impl FnOnce() -> io::Result<CapturedRenewalInputs>,
) -> Result<(), Refusal> {
    if (step.stop)() {
        return Err(Refusal::transient(
            identity_renewal::IDENTITY_RENEWAL_STOPPED,
        ));
    }
    identity_renewal::before_capture(step, capture)
}

/// Keep the new outcome vocabulary closed, just like `renew`.
pub(crate) fn decode(report: serde_json::Value) -> Option<RenewReport> {
    const OUTCOMES: &[&str] = &[
        "idle_renew_started",
        "epoch_active",
        "guarded",
        "busy",
        "no_identity",
        "worker_unavailable",
    ];
    let object = report.as_object()?;
    if object.len() != 1 {
        return None;
    }
    let outcome = object.get("outcome")?.as_str()?;
    OUTCOMES.contains(&outcome).then(|| RenewReport {
        outcome: outcome.into(),
    })
}

#[cfg(test)]
#[path = "idle_renewal_tests.rs"]
mod tests;
