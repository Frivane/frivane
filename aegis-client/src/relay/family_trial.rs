//! The short connect deadline of a family's one leading trial (review R2,
//! 13 Dec 2026). The client's order (relay_order_proven, binary only) puts a
//! family never tried first for one flow and marks the trial here; the
//! carrier loop, built into the Android library too, takes it at that flow's
//! first attempt. Only a trial puts a family never tried first, so a pending
//! trial of the family about to be tried first is that flow's.
use aegis_core::TunnelTransportFamily;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Connect deadline of a family leading its one trial.
pub(crate) const TRIAL_CONNECT_MS: u64 = 1_500;
/// A trial not started within this time is dropped.
const PENDING_FOR: Duration = Duration::from_secs(60);

static PENDING: Mutex<Vec<(TunnelTransportFamily, Instant)>> = Mutex::new(Vec::new());

/// Families never tried that lead because the only carrying families were
/// taken off the lead by R1 (review r3, N3). Set from the Brain's records for
/// each flow; empty while some family carries and on a cold start.
static UNPROVEN_LEAD: Mutex<Vec<TunnelTransportFamily>> = Mutex::new(Vec::new());

/// Record the families never tried that now lead (see [`UNPROVEN_LEAD`]).
#[cfg_attr(target_os = "android", allow(dead_code))]
pub(crate) fn set_unproven_lead(families: Vec<TunnelTransportFamily>) {
    *UNPROVEN_LEAD.lock().unwrap_or_else(|p| p.into_inner()) = families;
}

/// The connect deadline of an attempt on `family` at any place in the order:
/// the trial deadline while it is a family never tried that leads after R1
/// took the carrying ones off the lead. Not taken: every flow in that state
/// gets it, until the family has a result.
pub(crate) fn unproven_lead_ms(family: TunnelTransportFamily) -> Option<u64> {
    UNPROVEN_LEAD
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .contains(&family)
        .then_some(TRIAL_CONNECT_MS)
}

/// Mark a trial of `family` for the flow about to start.
#[cfg_attr(target_os = "android", allow(dead_code))]
pub(crate) fn pend(family: TunnelTransportFamily) {
    let mut pending = PENDING.lock().unwrap_or_else(|p| p.into_inner());
    pending.retain(|(_, at)| at.elapsed() < PENDING_FOR);
    pending.push((family, Instant::now()));
}

/// The connect deadline for a flow's first attempt on `family`: the trial
/// deadline when a trial of it is pending (taken once), else `None`.
pub(crate) fn connect_ms(family: TunnelTransportFamily) -> Option<u64> {
    let mut pending = PENDING.lock().unwrap_or_else(|p| p.into_inner());
    pending.retain(|(_, at)| at.elapsed() < PENDING_FOR);
    let index = pending.iter().position(|(pended, _)| *pended == family)?;
    pending.remove(index);
    Some(TRIAL_CONNECT_MS)
}
