//! S17b: the menu follows the filter while the provider holds the tunnel
//! blocked, and Disconnect works from that state.
use super::*;

const BLOCKED: &str = "held:leak_guard_filter_stopped";

fn status(refusal: Option<&str>) -> Run {
    ok_run(&json(&Reply::Status(StatusReport {
        session_phase: "joined".into(),
        session_refusal: refusal.map(str::to_owned),
    })))
}

fn no_cert() -> Run {
    failed_run(
        65,
        &json(&Reply::Refused("no_epoch".into())),
        "code:no_epoch\n",
    )
}

#[test]
fn a_light_refresh_reads_the_filter_while_the_tunnel_is_held() {
    let at = 1_800_000_000;
    let mut fake = Fake::new(vec![
        // The last full refresh saw the filter running. It has stopped.
        ("list", list(&[profile(true, 4)])),
        ("status", status(Some(BLOCKED))),
        ("cert-status", no_cert()),
        ("filter-status", filter("disabled", 31, "guarding")),
        // Switched on again: read once more, then left to full refreshes.
        ("list", list(&[profile(true, 3)])),
        ("status", status(None)),
        ("cert-status", no_cert()),
        ("filter-status", filter("ok", 0, "guarding")),
        ("list", list(&[profile(true, 3)])),
        ("status", status(None)),
        ("cert-status", no_cert()),
    ]);
    let mut obs = Observation {
        extension: ExtensionState::Enabled { build: None },
        identity_present: Some(true),
        filter: Probe::Ok(menu_model::FilterView {
            outcome: "ok".into(),
            mode: Some("guarding".into()),
        }),
        ..Observation::default()
    };
    refresh(&mut fake, &mut obs, false, at);
    assert_eq!(obs.guard(), GuardState::Off);
    refresh(&mut fake, &mut obs, false, at + 3);
    assert_eq!(obs.guard(), GuardState::On { guarding: true });
    refresh(&mut fake, &mut obs, false, at + 6);
    assert!(fake.script.is_empty(), "{:?}", fake.names());
}

#[test]
fn disconnect_from_a_held_tunnel_never_waits_for_the_provider() {
    // The provider answers: the exact profile is stopped.
    let mut fake = Fake::new(vec![
        ("list", list(&[profile(true, 4)])),
        ("profile-terms", terms()),
        ("disconnect", started(GENERATION)),
    ]);
    assert!(disconnect(&mut fake).ok);
    assert!(fake.script.is_empty());
    // It refuses its terms (a held identity that is gone, a Store a panicked
    // session still owns): macOS is asked to stop every Frivane profile.
    let mut fake = Fake::new(vec![
        ("list", list(&[profile(true, 4)])),
        (
            "profile-terms",
            failed_run(
                65,
                &json(&Reply::Refused("store_busy".into())),
                "code:store_busy\n",
            ),
        ),
        ("emergency-stop", ok_run("stop_requested=1\n")),
    ]);
    assert!(disconnect(&mut fake).ok);
    assert!(fake.script.is_empty());
}
