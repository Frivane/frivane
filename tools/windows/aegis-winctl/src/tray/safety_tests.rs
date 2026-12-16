//! Secret boundaries, locale behavior and scaled-window navigation.
use super::*;
use aegis_provision::SecretString;
use std::path::Path;

#[test]
fn diagnostics_refuse_secrets_even_when_they_look_like_codes() {
    for secret in [
        "password123",
        "private_key_material",
        "invitation_deadbeef",
        "SHA256:fixture",
        "a".repeat(64).as_str(),
    ] {
        let mut history = report::History::default();
        history.push(1, "password123", secret);
        let event = history.last().unwrap();
        assert_eq!(event.action, "unknown");
        assert_eq!(event.result, "unknown");
        assert!(!format!("{history:?}").contains(secret));
    }
    assert_eq!(report_codes::result("exit_0007"), "exit_7");
    assert_eq!(report_codes::result("start_failed_4294967296"), "unknown");
    assert_eq!(report_codes::result("auth_failed"), "auth_failed");
}

#[test]
fn form_secrets_never_become_command_arguments_or_debug_text() {
    let input = form::FormInput {
        host: "vps.invalid".into(),
        has_password: true,
        ..Default::default()
    };
    let secrets = form::Secrets {
        password: Some(SecretString::new("fixture_password_123".into())),
        passphrase: Some(SecretString::new("fixture_phrase_123".into())),
    };
    let args = form::install_argv(&input, l10n::Lang::Es);
    let line = command::parameters(&args).unwrap();
    for secret in ["fixture_password_123", "fixture_phrase_123"] {
        assert!(!line.contains(secret));
        assert!(!format!("{secrets:?}").contains(secret));
    }
    assert!(gui_console::parse_install(args, aegis_provision::Lang::Es).is_ok());
}

#[test]
fn all_three_languages_cover_buttons_and_provision_errors() {
    assert_eq!(l10n::from_langid(0x040a), l10n::Lang::Es);
    assert_eq!(l10n::from_langid(0x0c0a), l10n::Lang::Es);
    assert_eq!(l10n::from_arg("ES"), Some(l10n::Lang::Es));
    for lang in [l10n::Lang::En, l10n::Lang::Ru, l10n::Lang::Es] {
        l10n::with(lang, || {
            for button in screen::ALL_BUTTONS {
                assert!(!button.label().is_empty());
                if lang == l10n::Lang::Es {
                    let english = l10n::with(l10n::Lang::En, || button.label());
                    assert_ne!(button.label(), english);
                }
            }
            let error = form::validate(&form::FormInput::default(), lang).unwrap_err();
            assert_eq!(error.lang, l10n::provision(lang));
        });
    }
}

fn fixture_members() -> [String; 4] {
    [
        "{}",
        "public-device-ca",
        "public-inner-ca",
        "public-outer-ca",
    ]
    .map(str::to_owned)
}

#[test]
fn exported_invitation_is_the_same_canonical_cross_platform_format() {
    let token = "ab".repeat(32);
    let bytes = export::encode("fixture-device", &fixture_members(), &token).unwrap();
    let parsed = invite::parse(&bytes).unwrap();
    assert_eq!(parsed.device_id, "fixture-device");
    assert_eq!(parsed.token().expose(), token);
    assert!(!format!("{parsed:?}").contains(&token));
    assert!(export::encode("../escape", &fixture_members(), &token).is_err());
    let mut members = fixture_members();
    members[1] = "-----BEGIN PRIVATE KEY-----".into();
    assert!(export::encode("fixture-device", &members, &token).is_err());
}

#[test]
fn export_preserves_source_on_refusal_and_never_overwrites_a_file() {
    let temp = tempfile::tempdir().unwrap();
    let token = "cd".repeat(32);
    let encoded = export::encode("fixture-device", &fixture_members(), &token).unwrap();
    let package = invite::parse(&encoded).unwrap();
    let dir = invite::stage(&package, &temp.path().join("private"), false).unwrap();
    let target = temp.path().join("share.aegis-invite");
    crate::own_server::store::write_new(&target, b"existing", false).unwrap();
    assert!(export::save(&dir, &target).is_err());
    assert!(dir.join("invitation").exists());
    assert_eq!(std::fs::read(&target).unwrap(), b"existing");
    let target = temp.path().join("new.aegis-invite");
    export::save(&dir, &target).unwrap();
    assert!(!dir.join("invitation").exists());
    assert_eq!(std::fs::read(target).unwrap(), *encoded);
}

#[test]
fn export_is_only_available_after_an_invitation_result() {
    let mut screen = screen::Screen::new(l10n::Lang::En, true, false);
    assert_eq!(
        screen.on_button(screen::Button::SaveInvitation),
        screen::Command::None
    );
    screen.invitation_ready(Path::new("private-result").into());
    assert!(matches!(
        screen.on_button(screen::Button::SaveInvitation),
        screen::Command::SaveInvitation(_)
    ));
    assert_eq!(
        screen.on_button(screen::Button::Enroll),
        screen::Command::None
    );
    assert_eq!(
        screen.on_button(screen::Button::Revoke),
        screen::Command::None
    );
}

#[test]
fn copying_is_an_explicit_menu_action_only() {
    use menu::{Action, Item, State};
    let state = State {
        view: status::classify(&status::Probe::Failed, None, status::Start::Other, None),
        job: None,
        root_known: false,
        autostart: false,
        own_server_busy: false,
    };
    assert_eq!(menu::on_select(&state, Item::ShareLog), Action::ShareLog);
    for item in [
        Item::Connect,
        Item::Disconnect,
        Item::Join,
        Item::OwnServer,
        Item::Status,
        Item::Autostart,
        Item::Quit,
    ] {
        assert_ne!(menu::on_select(&state, item), Action::ShareLog);
    }
    let source = include_str!("../tray_win.rs");
    assert_eq!(source.matches("sys::copy_text(").count(), 1);
    assert!(!include_str!("../tray_win/owner_actions.rs").contains("copy_text"));
    assert!(!include_str!("../tray_win/invitation_export.rs").contains("copy_text"));
}

#[test]
fn enter_never_confirms_host_trust_or_server_update() {
    use gui_console::{Event, Question};
    let mut screen = screen::Screen::new(l10n::Lang::En, true, false);
    assert_eq!(
        screen.view().default_button(),
        Some(screen::Button::Install)
    );
    assert!(screen.submit(Ok(())));
    for question in [
        Question::HostKey {
            fingerprint: "SHA256:fixture".into(),
        },
        Question::Existing,
    ] {
        let (sender, _receiver) = std::sync::mpsc::channel();
        screen.on_event(Event::Ask(question, sender));
        assert_eq!(screen.view().default_button(), Some(screen::Button::Cancel));
    }
    // The sudo password goes to a server that is already confirmed: Enter
    // after typing it must send it, not cancel the install.
    let (sender, _receiver) = std::sync::mpsc::channel();
    screen.on_event(Event::Ask(Question::SudoPassword, sender));
    assert_eq!(
        screen.view().default_button(),
        Some(screen::Button::Continue)
    );
}

#[test]
fn invite_only_argv_cannot_change_carriers_or_enroll_this_pc() {
    let input = form::FormInput {
        host: "vps.invalid".into(),
        has_password: true,
        tcp_only: true,
        ..Default::default()
    };
    let args = form::invitation_argv(&input, l10n::Lang::Es, "fixture phone");
    let line = command::parameters(&args).unwrap();
    assert!(line.contains("--existing reuse"));
    assert!(line.contains("--no-enroll"));
    assert!(!line.contains("--carriers"));
    assert!(gui_console::parse_install(args, aegis_provision::Lang::Es).is_ok());
}

#[test]
fn joining_without_the_client_stops_before_the_invitation_is_read() {
    let window = include_str!("../tray_win.rs");
    let join = &window[window.find("fn join(path").unwrap()..];
    let refused = join.find("refuse(\"client_missing\")").unwrap();
    assert!(refused < join.find("readable_invitation(&path)").unwrap());
    assert!(refused < join.find("invite::stage").unwrap());
    let text = invite::text("client_missing");
    assert!(text.contains("aegis-client.exe"));
    assert_ne!(text, invite::text("invite_stage_failed"));
}

/// Every refusal the window writes into the history keeps its name in the
/// shared log.
#[test]
fn the_shared_log_knows_every_refusal_of_joining() {
    let sources = [include_str!("../tray_win.rs"), include_str!("invite.rs")];
    let mut seen = 0;
    for word in sources.iter().flat_map(|text| text.split('"')) {
        if word == "client_missing"
            || (word.starts_with("invite_")
                && word.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
        {
            assert_eq!(report_codes::result(word), word);
            seen += 1;
        }
    }
    assert!(seen > 10, "{seen}");
}
