//! Stop a service so that an explicit operator decision stays in force.
//!
//! SCM restarts a failed tunnel service on its own. A single stop request
//! therefore meets the service between a failure and its restart, or in a
//! start that has not finished and accepts no controls. This loop follows the
//! service through those states instead of reporting the first refusal. The
//! Win32 calls live in `native_halt.rs`.
use std::{io, time::Duration};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Phase {
    Stopped,
    /// SCM delivers no stop request before the service reports readiness.
    Starting,
    Stopping,
    Active,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Request {
    Delivered,
    /// The service changed state meanwhile or accepts no controls yet.
    Refused,
}

pub(super) trait Control {
    /// Current state. Retains the process serving it until a newer one starts.
    fn phase(&mut self) -> io::Result<Phase>;
    fn request_stop(&mut self) -> io::Result<Request>;
    /// Whether the last process that served this service still exists.
    fn process_remains(&mut self) -> io::Result<bool>;
    /// End exactly that process, never one selected by its name.
    fn terminate(&mut self) -> io::Result<()>;
    fn elapsed(&self) -> Duration;
    fn pause(&mut self);
}

/// When an explicit disconnect or uninstall ends the process itself. Its
/// persistent block survives that, and the route journal is recovered next.
#[derive(Clone, Copy)]
pub(super) struct Patience {
    pub starting: Duration,
    pub stopping: Duration,
    pub total: Duration,
    pub terminate: bool,
}

impl Patience {
    /// A plain `service stop` reports a service that does not stop.
    pub const REPORT: Self = Self {
        starting: Duration::from_secs(45),
        stopping: Duration::from_secs(45),
        total: Duration::from_secs(45),
        terminate: false,
    };
    pub const RETIRE: Self = Self {
        starting: Duration::from_secs(10),
        stopping: Duration::from_secs(45),
        total: Duration::from_secs(75),
        terminate: true,
    };
}

/// Returns whether the process had to be ended. The caller has already
/// disabled a service that must not come back.
pub(super) fn halt(control: &mut impl Control, patience: Patience) -> io::Result<bool> {
    let mut forced = false;
    let mut requested = false;
    loop {
        let phase = control.phase()?;
        if phase == Phase::Stopped && !control.process_remains()? {
            return Ok(forced);
        }
        // A restart that SCM had already begun gets its own request.
        if phase == Phase::Starting {
            requested = false;
        }
        if phase == Phase::Active && !requested {
            requested = control.request_stop()? == Request::Delivered;
        }
        let elapsed = control.elapsed();
        let limit = if phase == Phase::Starting {
            patience.starting
        } else {
            patience.stopping
        };
        if patience.terminate && !forced && elapsed >= limit {
            control.terminate()?;
            forced = true;
        }
        if elapsed >= patience.total {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                match phase {
                    Phase::Stopped => "service reported stopped but its process has not exited",
                    _ => "service transition timed out",
                },
            ));
        }
        control.pause();
    }
}

#[cfg(test)]
#[path = "halt_tests.rs"]
mod tests;
