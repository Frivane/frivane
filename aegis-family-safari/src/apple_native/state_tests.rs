use std::time::Duration;

use super::state::{
    Action, ConnState, FailReason, Machine, NwState, ReadyChecks, CONNECT_DEADLINE, VIABILITY_GRACE,
};

const ALL_OK: ReadyChecks = ReadyChecks {
    certificate_accepted: true,
    alpn_allowed: true,
    on_required_interface: true,
};

fn open() -> Machine {
    let mut m = Machine::new();
    assert_eq!(m.start(), Action::Start);
    assert_eq!(m.on_state(NwState::Preparing, ALL_OK), Action::Nothing);
    assert_eq!(m.on_state(NwState::Ready, ALL_OK), Action::OpenStream);
    m
}

#[test]
fn raw_states_map_and_unknown_is_invalid() {
    let mapped: Vec<NwState> = (0..7).map(NwState::from_raw).collect();
    assert_eq!(
        mapped,
        [
            NwState::Invalid,
            NwState::Waiting,
            NwState::Preparing,
            NwState::Ready,
            NwState::Failed,
            NwState::Cancelled,
            NwState::Invalid,
        ]
    );
}

#[test]
fn no_transfer_before_open_and_open_needs_every_check() {
    let mut m = Machine::new();
    assert!(!m.can_transfer());
    m.start();
    assert!(!m.can_transfer());
    for (checks, reason) in [
        (
            ReadyChecks {
                certificate_accepted: false,
                ..ALL_OK
            },
            FailReason::Certificate,
        ),
        (
            ReadyChecks {
                alpn_allowed: false,
                ..ALL_OK
            },
            FailReason::Alpn,
        ),
        (
            ReadyChecks {
                on_required_interface: false,
                ..ALL_OK
            },
            FailReason::PathLost,
        ),
    ] {
        let mut m = Machine::new();
        m.start();
        assert_eq!(m.on_state(NwState::Ready, checks), Action::Cancel);
        assert_eq!(m.state(), ConnState::Failed(reason));
        assert!(!m.can_transfer());
    }
    assert!(open().can_transfer());
}

#[test]
fn waiting_fails_at_the_deadline_only() {
    let mut m = Machine::new();
    m.start();
    assert_eq!(m.on_state(NwState::Waiting, ALL_OK), Action::Nothing);
    let step = CONNECT_DEADLINE / 3;
    assert_eq!(m.on_tick(step), Action::Nothing);
    assert_eq!(m.on_tick(step), Action::Nothing);
    assert_eq!(m.on_tick(step), Action::Cancel);
    assert_eq!(m.state(), ConnState::Failed(FailReason::Timeout));
    assert_eq!(open().on_tick(CONNECT_DEADLINE * 2), Action::Nothing);
}

#[test]
fn cancel_is_sent_once_and_terminal_states_stay() {
    let mut m = open();
    assert_eq!(m.on_io_error(), Action::Cancel);
    assert_eq!(m.close(), Action::Nothing);
    assert_eq!(m.on_network_error(57), Action::Nothing);
    assert_eq!(m.on_state(NwState::Ready, ALL_OK), Action::Nothing);
    assert_eq!(m.state(), ConnState::Failed(FailReason::Io));
    assert_eq!(m.on_state(NwState::Cancelled, ALL_OK), Action::Release);
    assert_eq!(m.state(), ConnState::Failed(FailReason::Io));
    assert!(m.is_terminal());

    let mut m = open();
    assert_eq!(m.close(), Action::Cancel);
    assert_eq!(m.close(), Action::Nothing);
    assert_eq!(m.on_state(NwState::Ready, ALL_OK), Action::Nothing);
    assert_eq!(m.on_state(NwState::Cancelled, ALL_OK), Action::Release);
    assert_eq!(m.state(), ConnState::Closed);
    assert_eq!(m.on_state(NwState::Cancelled, ALL_OK), Action::Nothing);
    assert_eq!(m.start(), Action::Nothing, "no restart after close");
}

#[test]
fn drop_before_start_releases_without_cancel() {
    let mut m = Machine::new();
    assert_eq!(m.close(), Action::Release);
    assert_eq!(m.state(), ConnState::Closed);
}

#[test]
fn path_loss_and_long_non_viability_fail_an_open_connection() {
    let mut m = open();
    assert_eq!(m.on_path(true, VIABILITY_GRACE / 2), Action::Nothing);
    assert_eq!(m.on_path(true, VIABILITY_GRACE), Action::Cancel);
    assert_eq!(m.state(), ConnState::Failed(FailReason::PathLost));
    let mut m = open();
    assert_eq!(m.on_path(false, Duration::ZERO), Action::Cancel);
}

#[test]
fn unexpected_reports_fail_closed() {
    let mut m = Machine::new();
    m.start();
    assert_eq!(m.on_state(NwState::Invalid, ALL_OK), Action::Cancel);
    assert_eq!(m.state(), ConnState::Failed(FailReason::Protocol));
    let mut m = open();
    assert_eq!(m.on_state(NwState::Waiting, ALL_OK), Action::Cancel);
    assert_eq!(m.state(), ConnState::Failed(FailReason::Protocol));
}
