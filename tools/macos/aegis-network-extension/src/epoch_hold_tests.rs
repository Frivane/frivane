//! S17b: the holds themselves, then the provider's decisions over real
//! sessions (`session_rebuild::tests::Host`) with the filter switched off.
use super::*;
use crate::{
    leak_guard::{filter_packet, Counters, Peer, PeerSet, Verdict},
    policy::Effect,
    session_rebuild::{
        tests::{ended, gated_relay, recorder, spawned_at, Host, FAST},
        REFUSALS,
    },
};
use std::{
    cell::Cell,
    sync::{atomic::AtomicBool, Arc},
    time::{Duration, Instant},
};

fn running() -> (Lifecycle, u64) {
    let mut lifecycle = Lifecycle::default();
    let g = lifecycle.admit().unwrap();
    assert_eq!(lifecycle.session_ready(g), Effect::ApplySettings);
    assert_eq!(lifecycle.ready(g), Ok(Effect::CompleteStart));
    (lifecycle, g)
}

fn started() -> Attachment {
    let filter = Attachment::new();
    filter.attach(7);
    filter
}

/// One observation, and whether it sealed the session.
fn observe(
    hold: &mut EpochHold,
    lifecycle: &mut Lifecycle,
    g: u64,
    filter: &Attachment,
    guarding: bool,
) -> (FilterStep, bool) {
    let sealed = Cell::new(false);
    let step = hold.observe_filter(lifecycle, g, filter, || guarding, || sealed.set(true));
    (step, sealed.get())
}

#[test]
fn a_filter_stop_reasserts_the_running_epoch_instead_of_failing_it() {
    let (mut l, g) = running();
    let filter = started();
    let mut hold = EpochHold::armed(g, filter.stops());
    assert_eq!(
        observe(&mut hold, &mut l, g, &filter, true),
        (FilterStep::Steady, false)
    );
    assert!(!hold.active());
    filter.detach();
    assert_eq!(
        observe(&mut hold, &mut l, g, &filter, true),
        (FilterStep::Stopped { sealed: true }, true)
    );
    // The settings stay: the epoch reasserts, so nothing cancels the tunnel.
    assert_eq!(l.phase, Phase::Reasserting);
    assert_eq!(hold.code(), Some(FILTER_STOPPED));
    for _ in 0..3 {
        assert_eq!(
            observe(&mut hold, &mut l, g, &filter, true),
            (FilterStep::Off, false)
        );
    }
    // Attached again, but the gate does not guard this epoch: still held.
    filter.attach(7);
    assert_eq!(
        observe(&mut hold, &mut l, g, &filter, false),
        (FilterStep::Off, false)
    );
    assert!(hold.active());
    assert_eq!(
        observe(&mut hold, &mut l, g, &filter, true),
        (FilterStep::Restored, false)
    );
    assert!(!hold.active());
    assert_eq!(l.phase, Phase::Reasserting, "a rebuild must follow");
    assert_eq!(
        observe(&mut hold, &mut l, g, &filter, true),
        (FilterStep::Steady, false)
    );
}

#[test]
fn a_filter_stop_counts_for_its_own_epoch_only_and_never_before_the_arm() {
    // v26: the provider-side enforcement of the leak guard's gate.
    let filter = started();
    filter.detach();
    filter.attach(7);
    let (mut l, g) = running();
    let mut hold = EpochHold::armed(g, filter.stops());
    let steady = (FilterStep::Steady, false);
    assert_eq!(observe(&mut hold, &mut l, g, &filter, true), steady);
    // A stop the epoch never recorded, or another epoch's record.
    filter.detach();
    for mut other in [EpochHold::default(), EpochHold::armed(g + 1, 1)] {
        assert_eq!(observe(&mut other, &mut l, g, &filter, true), steady);
        assert!(!other.active());
    }
    assert_eq!(observe(&mut hold, &mut l, g + 1, &filter, true), steady);
    assert_eq!(l.phase, Phase::Running);
    // Stopped and started between two observations: the guard was open in
    // between, so it is still a stop, lifted on the next one.
    filter.attach(7);
    assert_eq!(
        observe(&mut hold, &mut l, g, &filter, true),
        (FilterStep::Stopped { sealed: true }, true)
    );
    assert_eq!(
        observe(&mut hold, &mut l, g, &filter, true),
        (FilterStep::Restored, false)
    );
    // An epoch armed with no filter attached is held to the same rule.
    let (mut l, g) = running();
    let filter = Attachment::new();
    let mut hold = EpochHold::armed(g, filter.stops());
    filter.attach(9);
    assert_eq!(observe(&mut hold, &mut l, g, &filter, true), steady);
    filter.detach();
    assert_eq!(
        observe(&mut hold, &mut l, g, &filter, true),
        (FilterStep::Stopped { sealed: true }, true)
    );
}

#[test]
fn another_stop_during_the_hold_never_releases_it() {
    let (mut l, g) = running();
    let filter = started();
    let mut hold = EpochHold::armed(g, filter.stops());
    filter.detach();
    observe(&mut hold, &mut l, g, &filter, true);
    filter.attach(7);
    filter.detach();
    for _ in 0..3 {
        assert_eq!(
            observe(&mut hold, &mut l, g, &filter, true),
            (FilterStep::Off, false)
        );
    }
    filter.attach(7);
    assert_eq!(
        observe(&mut hold, &mut l, g, &filter, true),
        (FilterStep::Restored, false)
    );
}

#[test]
fn a_filter_stop_while_reasserting_holds_without_sealing_again() {
    let (mut l, g) = running();
    let filter = started();
    let mut hold = EpochHold::armed(g, filter.stops());
    assert_eq!(l.reassert(g), Ok(Effect::Reassert));
    filter.detach();
    assert_eq!(
        observe(&mut hold, &mut l, g, &filter, true),
        (FilterStep::Stopped { sealed: false }, false)
    );
    assert!(hold.active());
}

#[test]
fn a_refusal_outlives_the_filter_and_only_a_stop_ends_it() {
    let (mut l, g) = running();
    let filter = started();
    let mut hold = EpochHold::armed(g, filter.stops());
    assert_eq!(l.reassert(g), Ok(Effect::Reassert));
    hold.refuse("session_identity_refused");
    hold.refuse("session_panicked");
    assert_eq!(hold.code(), Some("session_identity_refused"), "the first");
    filter.detach();
    observe(&mut hold, &mut l, g, &filter, true);
    assert_eq!(hold.code(), Some(FILTER_STOPPED));
    filter.attach(7);
    assert_eq!(
        observe(&mut hold, &mut l, g, &filter, true),
        (FilterStep::Restored, false)
    );
    assert_eq!(hold.code(), Some("session_identity_refused"));
    // The user's stop leaves Reasserting whatever is held, and a filter that
    // moves afterwards no longer concerns the epoch.
    assert_eq!(l.stop(), Some((g, Effect::None)));
    filter.detach();
    assert_eq!(
        observe(&mut hold, &mut l, g, &filter, true),
        (FilterStep::Steady, false)
    );
    assert_eq!(l.joined(g), Effect::CompleteStop);
    assert_eq!(l.phase, Phase::Stopped);
}

#[test]
fn only_this_epochs_own_arm_counts_as_guarding() {
    let gate = Gate::new();
    let relay: std::net::SocketAddr = "192.0.2.1:443".parse().unwrap();
    let relays = PeerSet::one(Some(Peer::from(relay)));
    assert!(!guards_epoch(&gate, None, 1));
    let token = gate.arm_pins(&relays, false);
    let arm = Some((1, token));
    assert!(guards_epoch(&gate, arm, 1));
    assert!(!guards_epoch(&gate, arm, 2));
    assert!(!guards_epoch(&gate, None, 1));
    // Another provider instance's newer arm is not this epoch's.
    let newer = gate.arm_pins(&relays, false);
    assert!(!guards_epoch(&gate, arm, 1));
    assert!(gate.disarm(newer));
    assert!(!guards_epoch(&gate, Some((1, newer)), 1), "open");
}

#[test]
fn held_codes_are_stable_listed_and_marked() {
    assert!(REFUSALS.iter().any(|(code, _)| *code == FILTER_STOPPED));
    assert!(crate::apple::stable_fields(
        "session_held",
        &[FILTER_STOPPED]
    ));
    assert_eq!(
        held_code("held:leak_guard_filter_stopped"),
        Some(FILTER_STOPPED)
    );
    assert_eq!(held_code(FILTER_STOPPED), None);
}

impl Host {
    /// held_on_main: true while the epoch is held blocked.
    pub(crate) fn held(&mut self) -> bool {
        let (gate, arm, g) = (&self.gate, self.arm, self.g);
        let probe = &self.probe;
        let step = self.hold.observe_filter(
            &mut self.lifecycle,
            g,
            &self.filter,
            || guards_epoch(gate, arm, g),
            || probe.seal(FILTER_STOPPED),
        );
        match step {
            FilterStep::Stopped { sealed: true } => {
                self.reasserting = true;
                self.reassertions += 1;
            }
            FilterStep::Restored if !self.hold.active() && self.rebuilds.current.is_none() => {
                self.start_rebuild();
            }
            _ => {}
        }
        self.hold.active()
    }
}

/// The provider's side that needs NetworkExtension to run: the one cancel is
/// the failed start's, the hold is judged before anything is drained, and no
/// rebuilt session is taken while it lasts.
#[test]
fn the_provider_cancels_only_a_start_and_judges_the_hold_first() {
    let source = include_str!("apple.rs");
    let source = &source[..source.find("\nmod tests {").unwrap()];
    let body = |from: &str, to: &str| {
        let start = source.find(from).unwrap_or_else(|| panic!("{from}"));
        &source[start..start + source[start..].find(to).unwrap()]
    };
    assert_eq!(source.matches("self.cancelTunnelWithError(").count(), 1);
    assert!(body("fn fail_epoch_on_main(", "fn read_one_batch(").contains("cancelTunnelWithError("));
    // Its callers: the failEpoch: selector (a start that could not apply its
    // settings, or an unusable provider state) and a session that ended
    // before its epoch ran.
    assert_eq!(source.matches("self.fail_epoch_on_main(").count(), 2);
    assert!(body("fn session_changed(", "fn start_drain(")
        .contains("SessionView::Ended=>{drop(state);self.fail_epoch_on_main(g);return;}"));
    for running in [
        body("fn session_lost_on_main(", "fn start_rebuild("),
        body("fn rebuild_changed_on_main(", "fn held_on_main("),
        body("fn held_on_main(", "fn fail_epoch_on_main("),
    ] {
        assert!(!running.contains("fail_epoch"), "{running}");
    }
    let drain = body("fn drain_output(", "fn invalidate_drain(");
    let held = drain.find("if self.held_on_main(g)").unwrap();
    for later in [
        "self.flush_output(g)",
        "self.rebuild_changed_on_main(g)",
        "self.renewal_tick_on_main(g)",
    ] {
        assert!(held < drain.find(later).unwrap(), "{later}");
    }
    let changed = body("fn rebuild_changed_on_main(", "fn held_on_main(");
    assert!(
        changed.find("state.hold.active()").unwrap() < changed.find("rebuild_finished(").unwrap()
    );
}

#[test]
fn a_filter_stop_blocks_a_live_tunnel_until_the_filter_guards_again() {
    let (_relay, tree) = gated_relay(Arc::new(AtomicBool::new(true)));
    let (trace, events) = recorder();
    let mut host = Host::start(tree, Some(trace), FAST);
    host.tick();
    assert_eq!(host.packets(2), 2);
    host.filter.detach();
    host.tick();
    // Blocked at once, the settings untouched, and nothing is rebuilt while
    // the filter is off although the relay would serve it.
    assert!(host.reasserting && host.hold.active());
    assert_eq!(host.probe.phase_reader().snapshot().1, Some(FILTER_STOPPED));
    assert!(!host.tick_until(Duration::from_millis(600), |h| h.swaps > 0));
    assert!(spawned_at(&events).is_empty());
    assert_eq!(host.packets(5), 0);
    assert_eq!((host.applied, host.swaps, host.holds), (1, 0, 0));
    // The gate keeps guarding for this epoch, so the returning filter drops
    // everything but the relay from its first packet.
    let counters = Counters::new();
    let stray = [0u8; 60];
    let verdict = filter_packet(&host.gate, &counters, Some(b"en0"), 2, &stray);
    assert_eq!(verdict, Verdict::Drop);
    host.filter.attach(1);
    assert!(
        host.tick_until(Duration::from_secs(5), |h| h.swaps == 1),
        "{:?}",
        ended(&events)
    );
    assert!(!host.reasserting && !host.hold.active());
    assert_eq!(host.packets(2), 2);
    assert_eq!((host.applied, host.reassertions), (1, 1));
    assert!(host.stop().is_some());
}

#[test]
fn a_rebuild_in_flight_is_not_taken_while_the_filter_is_off() {
    let accepting = Arc::new(AtomicBool::new(true));
    let (_relay, tree) = gated_relay(accepting);
    let (trace, events) = recorder();
    let mut host = Host::start(tree, Some(trace), FAST);
    host.probe.seal("capture_lease_expired");
    host.tick();
    assert_eq!(host.reassertions, 1);
    host.filter.detach();
    // The rebuild finishes by itself; its session stays outside the path.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !host
        .rebuilds
        .current
        .as_ref()
        .is_some_and(|rebuild| rebuild.lock().unwrap().finished())
    {
        assert!(Instant::now() < deadline, "{:?}", ended(&events));
        host.tick();
        std::thread::sleep(Duration::from_millis(2));
    }
    for _ in 0..20 {
        host.tick();
    }
    assert_eq!((host.swaps, host.packets(3)), (0, 0));
    assert!(host.reasserting);
    host.filter.attach(1);
    assert!(host.tick_until(Duration::from_secs(5), |h| h.swaps >= 1));
    assert!(host.stop().is_some());
}

#[test]
fn an_explicit_stop_ends_a_held_tunnel_within_its_budget() {
    let (_relay, tree) = gated_relay(Arc::new(AtomicBool::new(true)));
    let mut host = Host::start(tree.clone(), None, FAST);
    host.filter.detach();
    host.tick();
    assert!(host.hold.active());
    // The filter never comes back: Disconnect does not wait for it.
    assert!(host.stop().is_some());
    assert_eq!(host.lifecycle.phase, Phase::Stopped);
    // And so while a rebuild was in flight when the filter stopped.
    let mut host = Host::start(tree, None, FAST);
    host.probe.seal("capture_lease_expired");
    host.tick();
    host.filter.detach();
    host.tick();
    assert!(host.hold.active());
    assert!(host.stop().is_some());
}

#[test]
fn the_desktop_file_names_a_hold_and_only_by_listed_codes() {
    use crate::menu_model::{Observation, Probe};
    let text = |code: &str| {
        let observation = Observation {
            provider: Probe::Ok(crate::provider_xpc::StatusReport {
                session_phase: "joined".into(),
                session_refusal: Some(code.into()),
            }),
            ..Observation::default()
        };
        crate::menu_diagnostics::friend_report(&crate::menu_diagnostics::FriendReport {
            now: 1_793_000_000,
            app_version: "0.3.52",
            app_build: "1",
            macos_version: "15.6.1",
            arch: "aarch64",
            observation: &observation,
            device_id: None,
            events: &[],
        })
    };
    for code in [
        "held:leak_guard_filter_stopped",
        "held:session_identity_refused",
    ] {
        assert!(
            text(code).contains(&format!("session_refusal={code}")),
            "{code}"
        );
    }
    for code in ["held:", "held:fixture-owner"] {
        assert!(!text(code).contains(code), "{code}");
    }
}
