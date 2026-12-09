//! Connection state machine of one `nw_connection`.
//!
//! The bridge feeds it Network.framework events from the connection's
//! dispatch queue and asks it what to do. It only ever moves forward: from
//! `Failed` or `Closed` there is no way back, no reconnect and no fallback.

use std::time::Duration;

/// How long `waiting`/`preparing` may last before the attempt fails.
pub const CONNECT_DEADLINE: Duration = Duration::from_secs(15);
/// How long an open connection may stay not viable before it fails.
pub const VIABILITY_GRACE: Duration = Duration::from_secs(5);

/// `nw_connection_state_t` (Network.framework `connection.h`, SDK 26.5).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NwState {
    Invalid,
    Waiting,
    Preparing,
    Ready,
    Failed,
    Cancelled,
}

impl NwState {
    /// Map the raw C value; unknown values count as `Invalid`.
    pub fn from_raw(raw: i32) -> Self {
        match raw {
            1 => NwState::Waiting,
            2 => NwState::Preparing,
            3 => NwState::Ready,
            4 => NwState::Failed,
            5 => NwState::Cancelled,
            _ => NwState::Invalid,
        }
    }
}

/// Why a connection failed. Every variant is terminal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailReason {
    /// `waiting`/`preparing` outlived [`CONNECT_DEADLINE`].
    Timeout,
    /// `failed` with this `nw_error` code.
    Network(i32),
    /// The negotiated ALPN is not in the offered list.
    Alpn,
    /// The path does not use the required interface, or stayed not viable.
    PathLost,
    /// Our certificate decision was "no" (the stack reports it as a
    /// failure; the bridge records the verify result before that).
    Certificate,
    /// A send or receive completion carried an error.
    Io,
    /// `invalid` or an event that cannot happen in the current state.
    Protocol,
}

/// What the bridge saw when the stack reported `ready`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadyChecks {
    pub certificate_accepted: bool,
    pub alpn_allowed: bool,
    pub on_required_interface: bool,
}

/// Our view of one connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnState {
    Created,
    Connecting { waited: Duration },
    Open,
    Closing,
    Failed(FailReason),
    Closed,
}

/// What the bridge must do after an event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Nothing,
    /// Call `nw_connection_start`.
    Start,
    /// Hand the stream up and arm the first receive.
    OpenStream,
    /// Call `nw_connection_cancel` (exactly once per connection).
    Cancel,
    /// Free buffers, wake every waiter with the final state.
    Release,
}

/// The state machine. `cancel_sent` makes `nw_connection_cancel` one-shot.
#[derive(Clone, Debug)]
pub struct Machine {
    state: ConnState,
    cancel_sent: bool,
}

impl Default for Machine {
    fn default() -> Self {
        Self::new()
    }
}

impl Machine {
    pub fn new() -> Self {
        Machine {
            state: ConnState::Created,
            cancel_sent: false,
        }
    }

    pub fn state(&self) -> ConnState {
        self.state
    }

    /// Bytes may move only while open.
    pub fn can_transfer(&self) -> bool {
        self.state == ConnState::Open
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self.state, ConnState::Failed(_) | ConnState::Closed)
    }

    /// Preflight passed: start the connection.
    pub fn start(&mut self) -> Action {
        if self.state != ConnState::Created {
            return Action::Nothing;
        }
        self.state = ConnState::Connecting {
            waited: Duration::ZERO,
        };
        Action::Start
    }

    fn fail(&mut self, reason: FailReason) -> Action {
        if self.is_terminal() {
            return Action::Nothing;
        }
        self.state = ConnState::Failed(reason);
        self.send_cancel()
    }

    fn send_cancel(&mut self) -> Action {
        if self.cancel_sent {
            Action::Nothing
        } else {
            self.cancel_sent = true;
            Action::Cancel
        }
    }

    /// A state report of the stack. `checks` matters only for `Ready`.
    pub fn on_state(&mut self, nw: NwState, checks: ReadyChecks) -> Action {
        match (self.state, nw) {
            (ConnState::Closed, _) => Action::Nothing,
            (_, NwState::Cancelled) => {
                self.state = match self.state {
                    ConnState::Failed(reason) => ConnState::Failed(reason),
                    _ => ConnState::Closed,
                };
                Action::Release
            }
            // Late reports after our own cancel or failure change nothing.
            (ConnState::Failed(_) | ConnState::Closing, _) => Action::Nothing,
            (ConnState::Connecting { .. }, NwState::Waiting | NwState::Preparing) => {
                Action::Nothing
            }
            (ConnState::Connecting { .. }, NwState::Ready) => self.on_ready(checks),
            (_, NwState::Failed) => self.fail(FailReason::Network(0)),
            _ => self.fail(FailReason::Protocol),
        }
    }

    fn on_ready(&mut self, checks: ReadyChecks) -> Action {
        if !checks.certificate_accepted {
            return self.fail(FailReason::Certificate);
        }
        if !checks.alpn_allowed {
            return self.fail(FailReason::Alpn);
        }
        if !checks.on_required_interface {
            return self.fail(FailReason::PathLost);
        }
        self.state = ConnState::Open;
        Action::OpenStream
    }

    /// `failed` with its `nw_error` code (the bridge reads it).
    pub fn on_network_error(&mut self, code: i32) -> Action {
        self.fail(FailReason::Network(code))
    }

    /// Time passed while connecting; fails at [`CONNECT_DEADLINE`].
    pub fn on_tick(&mut self, elapsed: Duration) -> Action {
        if let ConnState::Connecting { waited } = self.state {
            let waited = waited.saturating_add(elapsed);
            if waited >= CONNECT_DEADLINE {
                return self.fail(FailReason::Timeout);
            }
            self.state = ConnState::Connecting { waited };
        }
        Action::Nothing
    }

    /// The path changed while open. `None` = it no longer uses the required
    /// interface; `Some(d)` = not viable for `d`.
    pub fn on_path(&mut self, required_interface: bool, not_viable_for: Duration) -> Action {
        if self.state != ConnState::Open {
            return Action::Nothing;
        }
        if !required_interface || not_viable_for >= VIABILITY_GRACE {
            return self.fail(FailReason::PathLost);
        }
        Action::Nothing
    }

    /// A send or receive completion carried an error.
    pub fn on_io_error(&mut self) -> Action {
        self.fail(FailReason::Io)
    }

    /// The stream was dropped or the session cancelled.
    pub fn close(&mut self) -> Action {
        match self.state {
            ConnState::Created => {
                self.state = ConnState::Closed;
                Action::Release
            }
            ConnState::Connecting { .. } | ConnState::Open => {
                self.state = ConnState::Closing;
                self.send_cancel()
            }
            ConnState::Closing | ConnState::Failed(_) | ConnState::Closed => Action::Nothing,
        }
    }
}
