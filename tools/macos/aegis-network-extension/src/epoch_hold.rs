//! S17b: why a running epoch stays blocked without being rebuilt.
//!
//! S17 (`session_rebuild`) keeps the tunnel's settings while a lost session
//! is rebuilt. Two events used to cancel the tunnel instead, and a cancel
//! lets macOS restore the normal default route, so the traffic the user had
//! protected left directly:
//!
//! - the leak-guard filter stopped under the epoch (System Settings, or any
//!   signed host's `--disable-filter`). The epoch now seals its session,
//!   reasserts and passes nothing. It starts again only once the filter is
//!   attached and the gate still guards with this epoch's own arm; until
//!   then no rebuild starts and no finished one is taken.
//! - a refusal no rebuild can cure (`session_rebuild::Recovery::Terminal`:
//!   held identity, pinned peer, derived binding, claim custody, a panicked
//!   session). Nothing is built again and nothing releases this hold but the
//!   user's Disconnect.
//!
//! A hold never takes part in the stop path: `Lifecycle::stop` leaves
//! Reasserting whatever is held, and the stop joins the sealed session (or,
//! for one that unwound, ends the process at the stop budget) as before.
use crate::{
    leak_guard::{ArmToken, Attachment, Gate, Mode},
    policy::{Lifecycle, Phase},
};
use std::sync::{Mutex, PoisonError};

/// The refusal a filter stop seals the running session with, and the hold's
/// code while the filter is off.
pub(crate) const FILTER_STOPPED: &str = "leak_guard_filter_stopped";

/// What `status` reports before the code of a held epoch. The user's menu
/// tells "reconnecting" from "blocked until you act" by it.
pub(crate) const HELD_PREFIX: &str = "held:";

/// The code of a held epoch's reported refusal.
pub(crate) fn held_code(refusal: &str) -> Option<&str> {
    refusal.strip_prefix(HELD_PREFIX)
}

/// The code the running epoch is held with, for the XPC `status` verb.
static REPORTED: Mutex<Option<&'static str>> = Mutex::new(None);

/// Name the hold to `status`, or none once it is over.
pub(crate) fn publish(code: Option<&'static str>) {
    *REPORTED.lock().unwrap_or_else(PoisonError::into_inner) = code;
}

/// The refusal `status` reports: a hold names itself `held:CODE` in place
/// of the session's own `refusal`, because it lasts until the user acts.
pub(crate) fn reported_refusal(refusal: Option<&str>) -> Option<String> {
    match *REPORTED.lock().unwrap_or_else(PoisonError::into_inner) {
        Some(code) => Some(format!("{HELD_PREFIX}{code}")),
        None => refusal.map(str::to_owned),
    }
}

/// One observation of the filter by a running or reasserting epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FilterStep {
    /// The filter has not stopped since the epoch armed the guard.
    Steady,
    /// It stopped: the hold begins. `sealed` when the epoch was Running, so
    /// its session has just been sealed and the epoch now reasserts.
    Stopped { sealed: bool },
    /// Still stopped, or not yet guarding again for this epoch.
    Off,
    /// Attached again, and the gate guards with this epoch's arm.
    Restored,
}

/// What holds one epoch. The default holds nothing and watches no filter.
#[derive(Debug, Default)]
pub(crate) struct EpochHold {
    /// The epoch that armed the guard, and the filter's stop count it has
    /// accounted for: first the one read just before the arm.
    armed: Option<(u64, u64)>,
    filter_off: bool,
    refused: Option<&'static str>,
}

impl EpochHold {
    /// The holds of epoch `g`, whose guard is about to be armed. `stops` is
    /// read before the arm, so any stop from there on counts.
    pub(crate) fn armed(g: u64, stops: u64) -> Self {
        Self {
            armed: Some((g, stops)),
            ..Self::default()
        }
    }

    /// The epoch must pass nothing, start no rebuild and take no rebuilt
    /// session.
    pub(crate) fn active(&self) -> bool {
        self.code().is_some()
    }

    /// The hold the user is told about. The filter comes first: it is the
    /// one the user can lift without disconnecting.
    pub(crate) fn code(&self) -> Option<&'static str> {
        if self.filter_off {
            Some(FILTER_STOPPED)
        } else {
            self.refused
        }
    }

    /// Hold after a refusal no rebuild can cure. The first one stays.
    pub(crate) fn refuse(&mut self, code: &'static str) {
        self.refused.get_or_insert(code);
    }

    /// Observe the filter for epoch `g`. `seal` seals the running session;
    /// `guarding` is asked only while the filter is off. A filter that
    /// stopped and started between two observations is still a stop (the
    /// guard was open in between), and one that started and stopped again
    /// keeps the hold.
    pub(crate) fn observe_filter(
        &mut self,
        lifecycle: &mut Lifecycle,
        g: u64,
        filter: &Attachment,
        guarding: impl FnOnce() -> bool,
        seal: impl FnOnce(),
    ) -> FilterStep {
        if lifecycle.generation != g
            || !matches!(lifecycle.phase, Phase::Running | Phase::Reasserting)
        {
            return FilterStep::Steady;
        }
        let Some((armed, seen)) = self.armed else {
            return FilterStep::Steady;
        };
        if armed != g {
            return FilterStep::Steady;
        }
        // The count first: a stop that follows this read is a newer count on
        // the next observation, whatever `attached` says now.
        let stops = filter.stops();
        let attached = filter.attached();
        if stops != seen {
            self.armed = Some((g, stops));
            if self.filter_off {
                return FilterStep::Off;
            }
            self.filter_off = true;
            // Reasserting already: the lost session is sealed, and a rebuild
            // in flight is not taken while the hold is active.
            let sealed = lifecycle.reassert(g).is_ok();
            if sealed {
                seal();
            }
            return FilterStep::Stopped { sealed };
        }
        if !self.filter_off {
            return FilterStep::Steady;
        }
        if attached && guarding() {
            self.filter_off = false;
            return FilterStep::Restored;
        }
        FilterStep::Off
    }
}

/// Whether `gate` guards with the arm epoch `g` made. Another arm, an Open
/// gate and a torn read are all no.
pub(crate) fn guards_epoch(gate: &Gate, arm: Option<(u64, ArmToken)>, g: u64) -> bool {
    arm.filter(|(armed, _)| *armed == g)
        .is_some_and(|(_, token)| {
            let snapshot = gate.snapshot().0;
            snapshot.mode == Mode::Guarding && snapshot.token == token.get()
        })
}

#[cfg(test)]
#[path = "epoch_hold_tests.rs"]
mod tests;
