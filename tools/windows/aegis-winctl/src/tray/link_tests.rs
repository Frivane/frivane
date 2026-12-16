//! The icon says only what the service knows about its server.
use super::command::Outcome;
use super::menu::{self, Action, Item, State};
use super::status::{self, Probe, Reason, ServiceSnapshot, Start, Status, View};
use aegis_core::link_state::{Link, Record};

const PID: u32 = 4242;
const NOW: u64 = 1_000_000;

fn service(state_code: u32, stage: u32) -> Probe {
    Probe::Service(ServiceSnapshot {
        exists: true,
        state_code,
        win32_exit_code: if stage == 0 { 0 } else { 1066 },
        service_exit_code: stage,
        pid: if state_code == status::STOPPED {
            0
        } else {
            PID
        },
    })
}

fn word(link: Link, pid: u32, age_ms: u64) -> Option<(Record, u64)> {
    let written_ms = NOW - age_ms;
    let since_ms = 0;
    Some((
        Record {
            link,
            pid,
            since_ms,
            written_ms,
        },
        NOW,
    ))
}

fn look(probe: Probe, record: Option<(Record, u64)>) -> View {
    status::classify(&probe, None, Start::Itself, record)
}

fn no_link(link: Link, running: bool) -> View {
    View {
        status: Status::Error,
        reason: Reason::Link { link, running },
    }
}

#[test]
fn only_the_live_services_own_word_is_green() {
    let running = service(status::RUNNING, 0);
    let seen = look(running, word(Link::Confirmed, PID, 4_000));
    assert_eq!(seen.status, Status::Protected);
    for record in [
        None,
        word(Link::Confirmed, PID + 1, 0),
        word(Link::Confirmed, PID, 31_000),
    ] {
        let seen = look(running, record);
        assert_eq!(seen.reason, Reason::Unchecked);
        assert_ne!(seen.tint(), super::icon::Tint::Normal);
    }
}

#[test]
fn every_lost_link_names_its_reason_through_restarts() {
    let lost = [
        (Link::ServerSilent, 21),
        (Link::DeviceRejected, 22),
        (Link::CertificateExpired, 23),
        (Link::NoNetwork, 24),
    ];
    for (link, stage) in lost {
        let running = look(service(status::RUNNING, 0), word(link, PID, 0));
        assert_eq!(running, no_link(link, true));
        // Stopped until Windows starts it again, then starting.
        let stopped = look(service(status::STOPPED, stage), word(link, PID, 0));
        assert_eq!(stopped, no_link(link, false));
        let starting = look(service(status::START_PENDING, 0), word(link, 7, 0));
        assert_eq!(starting, no_link(link, true));
        assert_eq!(starting.tint(), super::icon::Tint::Alert);
    }
    // After Disconnect the old reason is not news.
    let off = status::classify(
        &service(status::STOPPED, 21),
        Some(0),
        Start::Disabled,
        None,
    );
    assert!(!matches!(off.reason, Reason::Link { .. }));
}

#[test]
fn disconnect_during_the_restarts_is_off_and_not_an_error() {
    // Ended while starting (1067) or refused by itself (1066 and a stage).
    for (win32_exit_code, service_exit_code) in [(1067, 0), (1066, 21), (1066, 50)] {
        let probe = Probe::Service(ServiceSnapshot {
            exists: true,
            state_code: status::STOPPED,
            win32_exit_code,
            service_exit_code,
            pid: 0,
        });
        let read = |blocks, start| status::classify(&probe, blocks, start, None);
        for blocks in [None, Some(0)] {
            let off = read(blocks, Start::Disabled);
            assert_eq!((off.status, off.reason), (Status::Off, Reason::Stopped));
        }
        // The block is still there: never "off".
        let held = read(Some(6), Start::Disabled);
        assert_eq!(held.reason, Reason::NetworkBlocked);
        // Nobody disconnected: the failure stays visible.
        for start in [Start::Itself, Start::Other] {
            assert_eq!(read(Some(0), start).status, Status::Error);
        }
    }
}

#[test]
fn connect_is_offered_only_when_the_service_does_not_try_by_itself() {
    let state = |view| State {
        view,
        job: None,
        root_known: true,
        autostart: true,
        own_server_busy: false,
    };
    let trying = state(no_link(Link::ServerSilent, true));
    assert_eq!(menu::on_select(&trying, Item::Connect), Action::Nothing);
    assert_eq!(
        menu::on_select(&trying, Item::Disconnect),
        Action::Disconnect
    );
    let stopped = state(no_link(Link::ServerSilent, false));
    assert_eq!(menu::on_select(&stopped, Item::Connect), Action::Connect);
}

#[test]
fn a_restart_of_one_reading_is_not_an_alarm() {
    let green = View {
        status: Status::Protected,
        reason: Reason::None,
    };
    let stop = look(service(status::STOPPED, 50), None);
    assert_eq!(stop.reason, Reason::Held);
    let (first, suspected) = status::settle(green, stop, false);
    assert_eq!((first.status, suspected), (Status::Connecting, true));
    assert_eq!(status::settle(first, stop, suspected), (stop, false));
    assert_eq!(status::settle(first, green, suspected), (green, false));
    let silent = no_link(Link::ServerSilent, true);
    assert_eq!(status::settle(green, silent, false), (silent, false));
}

#[test]
fn an_installed_client_is_updated_changed_and_removed_from_the_menu() {
    let state = |view, job| State {
        view,
        job,
        root_known: true,
        autostart: true,
        own_server_busy: false,
    };
    let refused = state(no_link(Link::DeviceRejected, true), None);
    for (item, action) in [
        (Item::Update, Action::PickUpdate),
        (Item::ChangeProfile, Action::ChangeProfile),
        (Item::Remove, Action::Remove),
        // A second service cannot exist: change its profile instead.
        (Item::Join, Action::Nothing),
    ] {
        assert_eq!(menu::on_select(&refused, item), action, "{item:?}");
    }
    let absent = View {
        status: Status::Off,
        reason: Reason::NotInstalled,
    };
    let absent = state(absent, None);
    assert_eq!(menu::on_select(&absent, Item::Join), Action::PickInvitation);
    assert_eq!(menu::on_select(&absent, Item::Remove), Action::Nothing);
    let updating = state(no_link(Link::ServerSilent, true), Some(menu::Job::Update));
    assert_eq!(menu::effective(&updating).code(), "updating");
}

#[test]
fn an_error_of_the_command_yields_to_the_word_of_a_service_that_keeps_trying() {
    let silent = no_link(Link::ServerSilent, true);
    let no_network = no_link(Link::NoNetwork, false);
    let green = look(
        service(status::RUNNING, 0),
        word(Link::Confirmed, PID, 4_000),
    );
    for view in [silent, no_network, green] {
        assert!(view.keeps_trying(Outcome::Failed(1)), "{view:?}");
        // Nothing ran, so the service says nothing about this command.
        assert!(!view.keeps_trying(Outcome::Declined));
        assert!(!view.keeps_trying(Outcome::StartFailed(0)));
    }
    let absent = View {
        status: Status::Off,
        reason: Reason::NotInstalled,
    };
    let held = look(service(status::STOPPED, 50), None);
    for view in [absent, held] {
        assert!(!view.keeps_trying(Outcome::Failed(1)), "{view:?}");
    }
}

#[test]
fn leaving_the_icon_says_that_the_vpn_stays_on() {
    use menu::Farewell;
    let quit = |view, own_server_busy| {
        let state = State {
            view,
            job: None,
            root_known: true,
            autostart: true,
            own_server_busy,
        };
        menu::on_select(&state, Item::Quit)
    };
    let green = View {
        status: Status::Protected,
        reason: Reason::None,
    };
    let off = |reason| View {
        status: Status::Off,
        reason,
    };
    for view in [
        green,
        no_link(Link::ServerSilent, true),
        no_link(Link::NoNetwork, false),
    ] {
        assert_eq!(quit(view, false), Action::Quit(Farewell::StaysOn));
    }
    assert_eq!(quit(green, true), Action::Quit(Farewell::InstallRunning));
    for reason in [Reason::Stopped, Reason::NotInstalled] {
        assert_eq!(quit(off(reason), false), Action::Quit(Farewell::Nothing));
    }
    let text = Farewell::StaysOn.question().expect("question");
    assert!(text.contains("VPN stays on") || text.contains("VPN останется включён"));
    assert_eq!(Farewell::Nothing.question(), None);
}
