//! What the installed client showed the tray in Windows with ordinary rights.
use super::l10n::{self, Lang};
use super::status::{self, Probe, Reason, ServiceSnapshot, Start, Status, View};
use super::{
    command::Outcome,
    screen::{Device, Screen},
};

fn stopped(win32_exit_code: u32, service_exit_code: u32) -> Probe {
    Probe::Service(ServiceSnapshot {
        exists: true,
        state_code: status::STOPPED,
        win32_exit_code,
        service_exit_code,
        pid: 0,
    })
}

#[test]
fn a_service_that_stopped_without_disconnect_is_not_called_off() {
    // `firewall::inspect` refuses ordinary users: the count is unknown.
    for probe in [stopped(0, 0), stopped(1077, 0), stopped(1066, 50)] {
        let held = status::classify(&probe, None, Start::Itself, None);
        assert_eq!((held.status, held.reason), (Status::Error, Reason::Held));
        assert!(held.installed(), "Connect and Disconnect stay available");
    }
    // `client disconnect` lifts the block and disables the service.
    let off = status::classify(&stopped(0, 0), None, Start::Disabled, None);
    assert_eq!((off.status, off.reason), (Status::Off, Reason::Stopped));
    // An administrator's reading decides by itself.
    let seen = status::classify(&stopped(0, 0), Some(0), Start::Itself, None);
    assert_eq!(seen.status, Status::Off);
    let seen = status::classify(&stopped(0, 0), Some(6), Start::Itself, None);
    assert_eq!(seen.reason, Reason::NetworkBlocked);
}

#[test]
fn the_tooltip_holds_the_whole_advice() {
    for reason in [Reason::NetworkBlocked, Reason::Held] {
        let view = View {
            status: Status::Error,
            reason,
        };
        for lang in [Lang::En, Lang::Ru, Lang::Es] {
            l10n::with(lang, || {
                assert_eq!(view.tooltip(), format!("{}\n{}", view.title(), view.hint()));
            });
        }
    }
}

fn device() -> Device {
    Device {
        machine_dir: "/pd/device".into(),
        result_dir: "/pd/device".into(),
    }
}

#[test]
fn an_enrolled_pc_is_not_called_connected_before_the_service_exists() {
    l10n::with(Lang::Ru, || {
        let joined = Screen::joined(Lang::Ru, device(), false);
        let mut enrolled = Screen::new(Lang::Ru, true, false);
        enrolled.phase = super::screen::Phase::Enrolling(device());
        enrolled.enroll_finished(Outcome::Done);
        for screen in [joined, enrolled] {
            let view = screen.view();
            assert!(view.hash_visible);
            assert!(view.status.contains("Туннель ещё не включён"));
            assert!(view.status.contains("manifest.json"));
        }
        let with_service = Screen::joined(Lang::Ru, device(), true).view();
        // `client upgrade` has no profile argument: do not send people there.
        assert!(with_service.status.contains("«Удалить…»"));
        assert!(!with_service.status.contains("client upgrade"));
    });
}

#[test]
fn an_installed_service_stops_joining_before_the_invitation_is_read() {
    let window = include_str!("../tray_win.rs");
    let join = &window[window.find("fn join(path").unwrap()..];
    let refused = join.find("refuse(\"service_already_installed\")").unwrap();
    assert!(refused < join.find("readable_invitation(&path)").unwrap());
    for lang in [Lang::En, Lang::Ru, Lang::Es] {
        l10n::with(lang, || {
            let text = super::invite::text("service_already_installed");
            let item = match lang {
                Lang::En => "Change Profile",
                Lang::Ru => "«Сменить профиль…»",
                Lang::Es => "«Cambiar perfil…»",
            };
            assert!(text.contains(item) && !text.contains("client "), "{text}");
        });
    }
    assert_eq!(
        super::report_codes::result("service_already_installed"),
        "service_already_installed"
    );
}

#[test]
fn a_failed_ssh_under_an_active_tunnel_says_to_disconnect() {
    use aegis_provision::{ErrorCode, ProvisionError};
    for (lang, word) in [
        (Lang::En, "Disconnect"),
        (Lang::Ru, "«Отключить»"),
        (Lang::Es, "«Desconectar»"),
    ] {
        l10n::with(lang, || {
            let error = |code| ProvisionError::new(code, "", l10n::provision(lang));
            let mut screen = Screen::new(lang, true, true);
            screen.owner_failed(&error(ErrorCode::ConnectFailed));
            assert!(!screen.view().status.contains(word));
            screen.set_network_held(true);
            screen.owner_failed(&error(ErrorCode::AuthFailed));
            assert!(!screen.view().status.contains(word));
            screen.owner_failed(&error(ErrorCode::ConnectFailed));
            let text = screen.view().status;
            assert!(
                text.contains(word) && text.contains("(connect_failed)"),
                "{text}"
            );
            screen.submit(Ok(()));
            screen.finished(
                Err(error(ErrorCode::ConnectFailed)),
                std::path::Path::new("/pd"),
            );
            assert!(screen.view().status.contains(word));
        });
    }
}
