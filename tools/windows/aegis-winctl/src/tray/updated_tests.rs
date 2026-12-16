//! Existing status and window flow regressions.
use super::*;

#[test]
fn status_words_are_bilingual_short_and_only_the_service_claims_a_link() {
    use aegis_core::link_state::Link;
    let no_link = |link| {
        let running = true;
        view(Status::Error, Reason::Link { link, running })
    };
    let views = [
        view(Status::Connecting, Reason::Unchecked),
        no_link(Link::ServerSilent),
        no_link(Link::DeviceRejected),
        no_link(Link::CertificateExpired),
        no_link(Link::NoNetwork),
        view(Status::Protected, Reason::None),
        view(Status::Connecting, Reason::None),
        view(Status::Disconnecting, Reason::None),
        view(Status::Off, Reason::Stopped),
        view(Status::Off, Reason::NotInstalled),
        view(Status::Error, Reason::NetworkBlocked),
        view(Status::Error, Reason::Held),
        view(
            Status::Error,
            Reason::Crashed {
                win32: 1,
                service: 0,
            },
        ),
        view(Status::Error, Reason::QueryFailed),
    ];
    let mut codes = Vec::new();
    for view in views {
        let en = l10n::with(Lang::En, || (view.title(), view.tooltip()));
        let ru = l10n::with(Lang::Ru, || (view.title(), view.tooltip()));
        assert_ne!(en.0, ru.0);
        assert!(en.0.starts_with("Frivane: ") && ru.0.starts_with("Frivane: "));
        assert!(ru.0.chars().any(|ch| ('а'..='я').contains(&ch)), "{}", ru.0);
        for tooltip in [&en.1, &ru.1] {
            assert!(tooltip.encode_utf16().count() <= 127, "{tooltip}");
            assert!(!tooltip.to_lowercase().contains("server is reachable"));
        }
        codes.push(view.code());
    }
    let unique: std::collections::BTreeSet<_> = codes.iter().collect();
    assert_eq!(unique.len(), codes.len(), "{codes:?}");
    let unchecked = view(Status::Connecting, Reason::Unchecked);
    let unchecked = l10n::with(Lang::Ru, || unchecked.tooltip());
    assert!(unchecked.contains("не проверяет"), "{unchecked}");
}

#[test]
fn screen_walks_form_key_stages_result_enroll_and_service() {
    let program_data = PathBuf::from("/pd");
    let mut screen = Screen::new(Lang::Ru, true, false);
    let view = screen.view();
    assert!(view.form_enabled && view.password_enabled && screen.closable());
    assert_eq!(
        view.buttons,
        [
            Button::Install,
            Button::Close,
            Button::Invite,
            Button::Devices,
            Button::Certificates,
            Button::NameDevice,
            Button::Revoke
        ]
    );
    assert_eq!(screen.on_button(Button::Install), Command::StartInstall);

    // A form error stays on the form with the provision text.
    let refused = ProvisionError::new(ErrorCode::EmptyHost, "", PLang::Ru);
    assert!(!screen.submit(Err(refused)));
    assert_eq!(screen.view().status, "Укажите адрес сервера.");
    assert_eq!(screen.view().tone, Tone::Error);

    assert!(screen.submit(Ok(())));
    let view = screen.view();
    assert!(!view.form_enabled && !screen.closable() && view.buttons.is_empty());
    assert_eq!(view.stages[0].1, Mark::Active);
    // Clicking a button that is not shown does nothing: no second install,
    // no closing while the install runs.
    assert_eq!(screen.on_button(Button::Install), Command::None);
    assert_eq!(screen.on_button(Button::Close), Command::None);
    assert_eq!(screen.on_button(Button::Cancel), Command::None);

    let (reply, answered) = mpsc::channel();
    screen.on_event(Event::Ask(
        Question::HostKey {
            fingerprint: FP.into(),
        },
        reply,
    ));
    let view = screen.view();
    assert_eq!(view.fingerprint.as_deref(), Some(FP));
    assert_eq!(view.buttons, [Button::Accept, Button::Cancel]);
    assert!(view.status.contains("ssh-keygen"));
    assert_eq!(screen.on_button(Button::Accept), Command::None);
    assert!(matches!(answered.try_recv(), Ok(Reply::Accept)));
    assert_eq!(screen.phase, Phase::Working);

    screen.on_event(Event::Stage(Stage::Installing));
    let marks: Vec<Mark> = screen.view().stages.iter().map(|(_, mark)| *mark).collect();
    assert_eq!(
        marks,
        [
            Mark::Done,
            Mark::Done,
            Mark::Active,
            Mark::Pending,
            Mark::Pending
        ]
    );
    assert!(screen.view().stages[2].0.contains("Устанавливаем"));

    let result_dir = PathBuf::from("/local/AEGIS-OwnServer").join(DEVICE);
    screen.finished(Ok(ok_body(false, &result_dir)), &program_data);
    let view = screen.view();
    assert_eq!(view.buttons, [Button::Enroll, Button::Close]);
    assert!(screen.closable());
    assert_eq!(
        screen.on_button(Button::Enroll),
        Command::StartEnroll {
            dir: result_dir.clone()
        }
    );
    screen.enroll_started();
    assert!(!screen.closable());
    assert_eq!(screen.view().stages[4].1, Mark::Active);
    screen.enroll_finished(Outcome::Declined);
    assert_eq!(screen.view().buttons, [Button::Enroll, Button::Close]);
    assert_eq!(screen.view().tone, Tone::Error);
    // The server refused the invitation: plain words, not "exit code 3".
    screen.on_button(Button::Enroll);
    screen.enroll_started();
    // Texts follow the language of the tray process, Russian here.
    l10n::with(Lang::Ru, || screen.enroll_finished(Outcome::Failed(3)));
    let refused = screen.view();
    assert_eq!(refused.tone, Tone::Error);
    assert_eq!(refused.buttons, [Button::Enroll, Button::Close]);
    assert!(
        refused.status.contains("истёк") && refused.status.contains("использовано"),
        "{}",
        refused.status
    );
    assert!(!refused.status.contains('3'), "{}", refused.status);
    // The join menu shows the same text for the same exit status.
    let joined = l10n::with(Lang::Ru, || {
        invite::enroll_failure(&Outcome::Failed(
            crate::own_server::EXIT_INVITATION_REFUSED as u32,
        ))
    });
    assert_eq!(joined, refused.status);
    let other = l10n::with(Lang::Ru, || invite::enroll_failure(&Outcome::Failed(2)));
    assert!(
        other.contains("own-server enroll") && other.contains('2'),
        "{other}"
    );
    for (lang, words) in [
        (Lang::En, ["expired", "already used"]),
        (Lang::Es, ["caducado", "ya se usó"]),
    ] {
        let text = l10n::with(lang, || invite::text("invitation_refused"));
        assert!(words.iter().all(|word| text.contains(word)), "{text}");
    }
    screen.on_button(Button::Enroll);
    screen.enroll_started();
    screen.enroll_finished(Outcome::Done);
    let view = screen.view();
    assert!(view.hash_visible);
    assert_eq!(view.buttons, [Button::InstallService, Button::Close]);
    let Phase::Enrolled(device) = &screen.phase else {
        panic!("not enrolled: {:?}", screen.phase);
    };
    // Enroll adopts the result into the machine-private directory.
    assert_eq!(
        device.machine_dir,
        screen::machine_dir(&program_data, DEVICE)
    );
    assert_eq!(
        device.profile(),
        program_data
            .join("AEGIS-OwnServer")
            .join(DEVICE)
            .join("config")
            .join("aegis-online.toml")
    );
    assert_eq!(device.result_dir, result_dir);
    assert_eq!(
        screen.on_button(Button::InstallService),
        Command::StartServiceInstall
    );
    assert!(!screen.service_install_started(false));
    assert_eq!(screen.view().tone, Tone::Error);
    assert!(screen.service_install_started(true));
    assert!(!screen.closable());
    let nowhere = status::View {
        status: status::Status::Off,
        reason: status::Reason::NotInstalled,
    };
    screen.service_install_finished(Outcome::Done, &nowhere, false);
    assert!(!screen.view().status.contains("Frivane test-mode driver"));
    assert_eq!(screen.phase, Phase::Finished);
    assert_eq!(screen.view().buttons, [Button::Close]);
    assert!(screen
        .view()
        .stages
        .iter()
        .all(|(_, mark)| *mark == Mark::Done));
}

#[test]
fn an_install_with_the_own_driver_reminds_to_remove_the_certificate() {
    let device = screen::Device {
        machine_dir: PathBuf::from("machine"),
        result_dir: PathBuf::from("result"),
    };
    let mut screen = Screen::joined(Lang::En, device, false);
    assert!(screen.service_install_started(true));
    let nowhere = status::View {
        status: status::Status::Off,
        reason: status::Reason::NotInstalled,
    };
    screen.service_install_finished(Outcome::Done, &nowhere, true);
    assert_eq!(screen.phase, Phase::Finished);
    assert!(screen.view().status.contains("Frivane test-mode driver"));
    assert!(screen.view().status.contains("step 7"));
}

#[test]
fn own_driver_without_test_mode_is_named_in_every_language() {
    // aegis-winctl refuses a kit whose own driver Windows will not load with
    // its own exit code; the person reads why, not "exit code 4".
    let refused = Outcome::Failed(command::TEST_MODE_EXIT);
    let en = l10n::with(Lang::En, || refused.text("install"));
    let ru = l10n::with(Lang::Ru, || refused.text("install"));
    let es = l10n::with(Lang::Es, || refused.text("install"));
    assert!(
        en.contains("test mode") && en.contains("Nothing was changed"),
        "{en}"
    );
    assert!(
        ru.contains("тестовом режиме") && ru.contains("Ничего не изменено"),
        "{ru}"
    );
    assert!(
        es.contains("modo de prueba") && es.contains("No se cambió nada"),
        "{es}"
    );
    assert!(![&en, &ru, &es].iter().any(|text| text.contains('4')));
    // Exit code 3 stays the refused invitation of own-server enroll.
    assert_ne!(
        command::TEST_MODE_EXIT as i64,
        crate::own_server::EXIT_INVITATION_REFUSED as i64
    );
}
