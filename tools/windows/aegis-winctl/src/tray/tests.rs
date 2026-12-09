//! aegis-tray logic tests, in the aegis-tray test binary on Linux, macOS and
//! Windows: no window, no SCM, no UAC. The own-server install runs
//! through `own_server::execute` with a stub installer, as the CLI tests do,
//! and a thread plays the window.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};

use aegis_provision::{
    Choice, ErrorCode, InstallRequest, Lang as PLang, Outcome as ProvisionOutcome, ProvisionError,
    SecretString, Stage,
};
use serde_json::{json, Value};

use super::command::{self, Outcome, Verb};
use super::form::{self, Auth, FormInput, Secrets};
use super::gui_console::{self, Event, GuiConsole, Question, Reply, Run};
use super::icon::{self, Tint};
use super::l10n::{self, Lang};
use super::menu::{self, Action, Item, Job};
use super::report::{self, History};
use super::screen::{self, Button, Command, Mark, Phase, Screen, Tone};
use super::status::{self, Probe, Reason, ServiceSnapshot, Status, View};
use super::{autostart, invite};
use crate::own_server::console::{Console, SecretKind};
use crate::own_server::Installer;

const FP: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const DEVICE: &str = "own-0011223344556677";
const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn snapshot(state_code: u32, win32: u32, service: u32) -> Probe {
    Probe::Service(ServiceSnapshot {
        exists: true,
        state_code,
        win32_exit_code: win32,
        service_exit_code: service,
    })
}

fn view(status: Status, reason: Reason) -> View {
    View { status, reason }
}

// ---------------------------------------------------------------- status

#[test]
fn status_follows_the_service_control_manager() {
    let cases = [
        (
            snapshot(status::RUNNING, 0, 0),
            None,
            Status::Protected,
            Reason::None,
        ),
        (
            snapshot(status::START_PENDING, 0, 0),
            None,
            Status::Connecting,
            Reason::None,
        ),
        (
            snapshot(status::CONTINUE_PENDING, 0, 0),
            None,
            Status::Connecting,
            Reason::None,
        ),
        (
            snapshot(status::STOP_PENDING, 0, 0),
            None,
            Status::Disconnecting,
            Reason::None,
        ),
        (
            snapshot(status::STOPPED, 0, 0),
            Some(0),
            Status::Off,
            Reason::Stopped,
        ),
        // Never started since boot is off, not a failure.
        (
            snapshot(status::STOPPED, 1077, 0),
            None,
            Status::Off,
            Reason::Stopped,
        ),
        (
            snapshot(status::STOPPED, 1066, 0),
            None,
            Status::Off,
            Reason::Stopped,
        ),
        (
            snapshot(status::STOPPED, 1066, 7),
            None,
            Status::Error,
            Reason::Crashed {
                win32: 1066,
                service: 7,
            },
        ),
        (
            snapshot(status::STOPPED, 5, 0),
            None,
            Status::Error,
            Reason::Crashed {
                win32: 5,
                service: 0,
            },
        ),
        (
            snapshot(status::PAUSED, 0, 0),
            None,
            Status::Error,
            Reason::Paused,
        ),
        (snapshot(99, 0, 0), None, Status::Error, Reason::QueryFailed),
        // The kill switch still holds the network after the service stopped.
        (
            snapshot(status::STOPPED, 0, 0),
            Some(3),
            Status::Error,
            Reason::NetworkBlocked,
        ),
        // Filters while running are the tunnel's own protection.
        (
            snapshot(status::RUNNING, 0, 0),
            Some(3),
            Status::Protected,
            Reason::None,
        ),
        (
            Probe::Service(ServiceSnapshot::default()),
            None,
            Status::Off,
            Reason::NotInstalled,
        ),
        (Probe::Failed, None, Status::Error, Reason::QueryFailed),
    ];
    for (probe, blocks, expected_status, expected_reason) in cases {
        let got = status::classify(&probe, blocks);
        assert_eq!(
            (got.status, got.reason),
            (expected_status, expected_reason),
            "{probe:?} blocks={blocks:?}"
        );
    }
}

#[test]
fn status_reads_the_json_of_aegis_winctl_service_status() {
    // `service::query` output, as `aegis-winctl service status` prints it.
    let running = json!({"name":"AegisClient","exists":true,"state":"RUNNING","state_code":4,
        "process_id":4242,"win32_exit_code":0,"service_exit_code":0});
    assert_eq!(
        ServiceSnapshot::from_query(&running),
        Some(ServiceSnapshot {
            exists: true,
            state_code: 4,
            win32_exit_code: 0,
            service_exit_code: 0
        })
    );
    let missing = json!({"name":"AegisClient","exists":false});
    assert_eq!(
        ServiceSnapshot::from_query(&missing),
        Some(ServiceSnapshot::default())
    );
    assert_eq!(ServiceSnapshot::from_query(&json!({"exists": true})), None);
    assert_eq!(ServiceSnapshot::from_query(&json!({})), None);
}

#[test]
fn status_words_are_bilingual_short_and_do_not_claim_relay_health() {
    let views = [
        view(Status::Protected, Reason::None),
        view(Status::Connecting, Reason::None),
        view(Status::Disconnecting, Reason::None),
        view(Status::Off, Reason::Stopped),
        view(Status::Off, Reason::NotInstalled),
        view(Status::Error, Reason::NetworkBlocked),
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
        assert!(en.0.starts_with("AEGIS: ") && ru.0.starts_with("AEGIS: "));
        assert!(ru.0.chars().any(|ch| ('а'..='я').contains(&ch)), "{}", ru.0);
        for tooltip in [&en.1, &ru.1] {
            assert!(tooltip.encode_utf16().count() <= 127, "{tooltip}");
            assert!(!tooltip.to_lowercase().contains("server is reachable"));
        }
        codes.push(view.code());
    }
    let unique: std::collections::BTreeSet<_> = codes.iter().collect();
    assert_eq!(unique.len(), codes.len(), "{codes:?}");
    let protected = l10n::with(Lang::Ru, || view(Status::Protected, Reason::None).tooltip());
    assert!(protected.contains("не проверяет"), "{protected}");
}

#[test]
fn tooltips_are_cut_on_character_boundaries() {
    let long = "щ".repeat(300);
    let cut = status::cut_utf16(&long, 127);
    assert_eq!(cut.encode_utf16().count(), 127);
    let emoji = "🛡".repeat(100);
    let cut = status::cut_utf16(&emoji, 127);
    assert_eq!(cut.encode_utf16().count(), 126);
    assert!(cut.chars().all(|ch| ch == '🛡'));
}

// ------------------------------------------------------------------ menu

fn menu_state(view: View) -> menu::State {
    menu::State {
        view,
        job: None,
        root_known: true,
        autostart: false,
        own_server_busy: false,
    }
}

fn enabled(state: &menu::State, item: Item) -> bool {
    menu::entries(state)
        .into_iter()
        .find(|entry| entry.item == Some(item))
        .map(|entry| entry.enabled)
        .unwrap()
}

#[test]
fn menu_offers_connect_or_disconnect_from_the_service_state() {
    let off = menu_state(view(Status::Off, Reason::Stopped));
    assert!(enabled(&off, Item::Connect) && !enabled(&off, Item::Disconnect));
    let on = menu_state(view(Status::Protected, Reason::None));
    assert!(!enabled(&on, Item::Connect) && enabled(&on, Item::Disconnect));
    let connecting = menu_state(view(Status::Connecting, Reason::None));
    assert!(!enabled(&connecting, Item::Connect) && enabled(&connecting, Item::Disconnect));
    // An error offers both: reconnect, or disconnect to release the network.
    let blocked = menu_state(view(Status::Error, Reason::NetworkBlocked));
    assert!(enabled(&blocked, Item::Connect) && enabled(&blocked, Item::Disconnect));
    let missing = menu_state(view(Status::Off, Reason::NotInstalled));
    assert!(!enabled(&missing, Item::Connect) && !enabled(&missing, Item::Disconnect));
    assert!(enabled(&missing, Item::Join) && enabled(&missing, Item::OwnServer));
    let unknown = menu_state(view(Status::Error, Reason::QueryFailed));
    assert!(!enabled(&unknown, Item::Connect) && !enabled(&unknown, Item::Disconnect));
    // Without the root from SCM there is nothing to pass to --root.
    let mut rootless = menu_state(view(Status::Off, Reason::Stopped));
    rootless.root_known = false;
    assert!(!enabled(&rootless, Item::Connect));
}

#[test]
fn one_elevated_action_at_a_time_and_stale_clicks_do_nothing() {
    let mut state = menu_state(view(Status::Off, Reason::Stopped));
    assert_eq!(menu::on_select(&state, Item::Connect), Action::Connect);
    state.job = menu::job_for(Action::Connect);
    assert_eq!(state.job, Some(Job::Connect));
    assert_eq!(menu::effective(&state).status, Status::Connecting);
    for item in [Item::Connect, Item::Disconnect, Item::Join] {
        assert!(!enabled(&state, item), "{item:?}");
        assert_eq!(menu::on_select(&state, item), Action::Nothing);
    }
    // Own server, the log and quitting stay available.
    assert_eq!(
        menu::on_select(&state, Item::OwnServer),
        Action::OpenOwnServer
    );
    assert_eq!(menu::on_select(&state, Item::ShareLog), Action::ShareLog);
    assert_eq!(menu::on_select(&state, Item::Status), Action::Nothing);
    state.job = Some(Job::Disconnect);
    state.view = view(Status::Protected, Reason::None);
    assert_eq!(menu::effective(&state).status, Status::Disconnecting);
    state.job = None;
    state.own_server_busy = true;
    assert_eq!(
        menu::on_select(&state, Item::Quit),
        Action::Quit { confirm: true }
    );
    assert_eq!(menu::on_select(&state, Item::Join), Action::Nothing);
}

#[test]
fn menu_ids_round_trip_and_labels_are_bilingual() {
    let state = menu_state(view(Status::Protected, Reason::None));
    let en = l10n::with(Lang::En, || menu::entries(&state));
    let ru = l10n::with(Lang::Ru, || menu::entries(&state));
    assert_eq!(en.len(), ru.len());
    let mut ids = std::collections::BTreeSet::new();
    for (en, ru) in en.iter().zip(&ru) {
        if let Some(item) = en.item {
            assert_eq!(Item::from_id(item.id()), Some(item));
            assert!(ids.insert(item.id()));
            assert_ne!(en.label, ru.label, "{item:?}");
        }
    }
    let labels: Vec<&str> = ru.iter().map(|entry| entry.label.as_str()).collect();
    for wanted in [
        "Подключить",
        "Отключить",
        "Присоединиться по приглашению…",
        "Свой сервер…",
        "Поделиться журналом",
        "Выход",
    ] {
        assert!(labels.contains(&wanted), "{wanted}");
    }
    assert_eq!(Item::from_id(0), None);
    let mut checked = menu_state(view(Status::Off, Reason::Stopped));
    checked.autostart = true;
    assert!(menu::entries(&checked)
        .iter()
        .any(|entry| entry.item == Some(Item::Autostart) && entry.checked));
}

// ------------------------------------------------------------------ form

fn input(host: &str, port: &str, user: &str, auth: Auth) -> FormInput {
    FormInput {
        host: host.into(),
        port: port.into(),
        user: user.into(),
        auth,
        key_path: None,
        has_password: true,
        tcp_only: false,
    }
}

fn code(result: Result<(), ProvisionError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code)
}

#[test]
fn form_uses_the_cli_and_macos_rules_before_any_secret() {
    let ok = input("203.0.113.10", "22", "root", Auth::Password);
    assert_eq!(code(form::validate(&ok, Lang::Ru)), None);
    assert_eq!(
        code(form::validate(
            &input("", "22", "root", Auth::Password),
            Lang::Ru
        )),
        Some(ErrorCode::EmptyHost)
    );
    for port in ["0", "65536", "abc", "-1"] {
        assert_eq!(
            code(form::validate(
                &input("vps.example", port, "root", Auth::Password),
                Lang::Ru
            )),
            Some(ErrorCode::BadPort),
            "{port}"
        );
    }
    assert_eq!(
        code(form::validate(
            &input("vps.example", "22", " ", Auth::Password),
            Lang::Ru
        )),
        Some(ErrorCode::EmptyUser)
    );
    let mut no_password = ok.clone();
    no_password.has_password = false;
    assert_eq!(
        code(form::validate(&no_password, Lang::Ru)),
        Some(ErrorCode::AuthMissing)
    );
    let mut no_key = ok.clone();
    no_key.auth = Auth::Key;
    assert_eq!(
        code(form::validate(&no_key, Lang::En)),
        Some(ErrorCode::AuthMissing)
    );
    no_key.key_path = Some(PathBuf::from("/tmp/id_ed25519"));
    assert_eq!(code(form::validate(&no_key, Lang::En)), None);
    // The texts are aegis-provision's, in the app's language.
    let error = form::validate(&input("", "22", "root", Auth::Password), Lang::Ru).unwrap_err();
    assert_eq!(error.to_string(), "Укажите адрес сервера.");
    let error = form::validate(&input("", "22", "root", Auth::Password), Lang::En).unwrap_err();
    assert_eq!(error.to_string(), "Enter the server address.");
}

#[test]
fn form_arguments_are_the_cli_ones_and_never_hold_a_secret() {
    let mut key = input("vps.example", "2222", "admin", Auth::Key);
    key.key_path = Some(PathBuf::from("/keys/id_ed25519"));
    let argv = form::install_argv(&key, Lang::Ru);
    let text: Vec<String> = argv
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        &text[1..],
        [
            "own-server",
            "install",
            "--host",
            "vps.example",
            "--port",
            "2222",
            "--user",
            "admin",
            "--lang",
            "ru",
            "--existing",
            "ask",
            "--key",
            "/keys/id_ed25519"
        ]
    );
    // The CLI parser accepts exactly these arguments.
    assert!(gui_console::parse_install(argv, PLang::Ru).is_ok());
    // Password mode never passes a key, even if one was chosen earlier.
    let mut password = key.clone();
    password.auth = Auth::Password;
    let text: Vec<String> = form::install_argv(&password, Lang::En)
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    assert!(!text.iter().any(|arg| arg == "--key"));
    assert!(text.contains(&"en".to_owned()));
    // No option for a secret exists, so none can be built.
    for flag in ["--password", "--passphrase", "--password-stdin"] {
        assert!(!text.iter().any(|arg| arg == flag));
    }
    // «Только TCP» off sends no carrier choice; on, `--carriers tcp-only`,
    // which the CLI parser accepts.
    assert!(!text.iter().any(|arg| arg == "--carriers"));
    let mut tcp = password.clone();
    tcp.tcp_only = true;
    let argv = form::install_argv(&tcp, Lang::Ru);
    let text: Vec<String> = argv
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    assert_eq!(&text[text.len() - 2..], ["--carriers", "tcp-only"]);
    assert!(gui_console::parse_install(argv, PLang::Ru).is_ok());
}

#[test]
fn secret_fields_are_wiped_after_reading() {
    let mut units: Vec<u16> = "пароль-1".encode_utf16().chain([0, 7, 7]).collect();
    let secret = form::secret_from_utf16(&mut units).unwrap();
    assert_eq!(secret.expose(), "пароль-1");
    assert!(units.iter().all(|unit| *unit == 0));
    let mut empty = vec![0u16; 8];
    assert!(form::secret_from_utf16(&mut empty).is_none());
    let mut lone_surrogate = vec![0xd800u16, 0x41, 0x42];
    assert!(form::secret_from_utf16(&mut lone_surrogate).is_none());
    assert!(lone_surrogate.iter().all(|unit| *unit == 0));
    let mut long = vec![0x41u16; form::FIELD_LIMIT + 1];
    assert!(form::secret_from_utf16(&mut long).is_none());
    assert!(long.iter().all(|unit| *unit == 0));

    let mut secrets = Secrets {
        password: Some(SecretString::new("pw-planted".into())),
        passphrase: Some(SecretString::new("phrase-planted".into())),
    };
    let debug = format!("{secrets:?}");
    assert!(!debug.contains("planted") && debug.contains("redacted"));
    assert!(secrets.holds_any());
    secrets.wipe();
    assert!(!secrets.holds_any());
}

// ------------------------------------------------------- console + install

/// A console whose window is a test thread.
fn console_pair(secrets: Secrets) -> (GuiConsole, mpsc::Receiver<Event>, Arc<Mutex<usize>>) {
    let (events, received) = mpsc::channel();
    let wakes = Arc::new(Mutex::new(0usize));
    let counter = Arc::clone(&wakes);
    let wake: gui_console::Wake = Arc::new(move || *counter.lock().unwrap() += 1);
    (GuiConsole::new(events, wake, secrets), received, wakes)
}

/// Answer each question from a script; collect stages.
fn window_thread(
    received: mpsc::Receiver<Event>,
    mut answers: VecDeque<Reply>,
) -> std::thread::JoinHandle<(Vec<Stage>, Vec<Question>)> {
    std::thread::spawn(move || {
        let mut stages = Vec::new();
        let mut questions = Vec::new();
        for event in received {
            match event {
                Event::Stage(stage) => stages.push(stage),
                Event::Ask(question, reply) => {
                    questions.push(question);
                    if let Some(answer) = answers.pop_front() {
                        let _ = reply.send(answer);
                    }
                }
            }
        }
        (stages, questions)
    })
}

#[test]
fn window_console_answers_with_buttons_and_hands_each_form_secret_once() {
    let secrets = Secrets {
        password: Some(SecretString::new("pw".into())),
        passphrase: Some(SecretString::new("phrase".into())),
    };
    let (mut console, received, wakes) = console_pair(secrets);
    let window = window_thread(
        received,
        VecDeque::from([
            Reply::Accept,
            Reply::Reuse,
            Reply::Secret(SecretString::new("sudo-pw".into())),
            Reply::Reject,
            Reply::Update,
        ]),
    );
    assert!(console.interactive());
    let login = console.secret_for(SecretKind::Login, "prompt").unwrap();
    assert_eq!(login.unwrap().expose(), "pw");
    assert!(console
        .secret_for(SecretKind::Login, "prompt")
        .unwrap()
        .is_none());
    let phrase = console
        .secret_for(SecretKind::Passphrase, "prompt")
        .unwrap();
    assert_eq!(phrase.unwrap().expose(), "phrase");
    // No free-form questions in the window.
    assert!(console.secret("anything").unwrap().is_none());
    assert!(console.answer("anything").unwrap().is_none());
    assert_eq!(console.host_key_decision(FP), Some(true));
    assert_eq!(console.existing_decision(), Some(Choice::Reuse));
    let sudo = console.secret_for(SecretKind::Sudo, "prompt").unwrap();
    assert_eq!(sudo.unwrap().expose(), "sudo-pw");
    assert_eq!(console.host_key_decision(FP), Some(false));
    assert_eq!(console.existing_decision(), Some(Choice::Update));
    console.stage(Stage::Installing, PLang::Ru);
    drop(console);
    let (stages, questions) = window.join().unwrap();
    assert_eq!(stages, [Stage::Installing]);
    assert_eq!(
        questions,
        [
            Question::HostKey {
                fingerprint: FP.into()
            },
            Question::Existing,
            Question::SudoPassword,
            Question::HostKey {
                fingerprint: FP.into()
            },
            Question::Existing,
        ]
    );
    assert!(*wakes.lock().unwrap() >= 6);
}

#[test]
fn a_closed_window_answers_no() {
    let (mut console, received, _) = console_pair(Secrets::default());
    drop(received);
    assert_eq!(console.host_key_decision(FP), Some(false));
    assert_eq!(console.existing_decision(), Some(Choice::Cancel));
    assert!(console.secret_for(SecretKind::Sudo, "p").unwrap().is_none());
    // A window that drops the question without answering is also "no".
    let (mut console, received, _) = console_pair(Secrets::default());
    let window = window_thread(received, VecDeque::new());
    assert_eq!(console.host_key_decision(FP), Some(false));
    drop(console);
    window.join().unwrap();
}

#[derive(Clone, Debug, Default)]
struct Seen {
    password: Option<String>,
    identity: bool,
    fingerprint: Option<String>,
}

fn provision_outcome() -> ProvisionOutcome {
    ProvisionOutcome {
        fingerprint: FP.into(),
        device_id: DEVICE.into(),
        digest: "d".repeat(64),
        advertise: "203.0.113.10".into(),
        relay_port: 443,
        enroll_port: 9445,
        product_mode: "full-wide-tun".into(),
        decision: "install".into(),
        carriers: "tcp-only".into(),
        macos_packet: false,
        profile: br#"{"schema":"aegis_device_bundle_v4"}"#.to_vec(),
        ca_pem: b"-----BEGIN CERTIFICATE-----\n".to_vec(),
        invitation: SecretString::new("invitation-planted-secret".into()),
        completion_warning: None,
    }
}

/// The SSH handler's order: host key first, then the five stages.
fn stub_installer(seen: Arc<Mutex<Vec<Seen>>>) -> Installer {
    Box::new(move |request: &mut InstallRequest| {
        seen.lock().unwrap().push(Seen {
            password: request.password.as_ref().map(|s| s.expose().to_owned()),
            identity: request.identity_pem.is_some(),
            fingerprint: request.fingerprint.clone(),
        });
        if request.fingerprint.is_none() {
            let confirm = request.confirm_host_key.clone().unwrap();
            if !confirm(FP) {
                return Err(ProvisionError::new(
                    ErrorCode::HostKeyUnconfirmed,
                    "",
                    request.lang,
                ));
            }
        }
        if let Some(progress) = request.on_progress.clone() {
            for stage in [
                Stage::Connecting,
                Stage::Checking,
                Stage::Installing,
                Stage::Configuring,
            ] {
                progress(stage, "");
            }
        }
        Ok(provision_outcome())
    })
}

struct Kit {
    dir: tempfile::TempDir,
}

impl Kit {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("own-server-x86_64.aegis"), b"x86-package").unwrap();
        std::fs::write(dir.path().join("own-server.pub"), "01".repeat(32)).unwrap();
        Self { dir }
    }

    /// The window's arguments plus a private state directory and no
    /// enrollment, so the test writes nothing outside its temp directory.
    fn argv(&self, form_input: &FormInput) -> Vec<OsString> {
        let mut argv = form::install_argv(form_input, Lang::Ru);
        argv.push("--state-dir".into());
        argv.push(self.dir.path().join("state").into_os_string());
        argv.push("--no-enroll".into());
        argv
    }
}

fn run_window_install(
    kit: &Kit,
    form_input: &FormInput,
    secrets: Secrets,
    answers: Vec<Reply>,
) -> (
    Result<Value, ProvisionError>,
    Vec<Stage>,
    Vec<Question>,
    Vec<Seen>,
) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (events, received) = mpsc::channel();
    let window = window_thread(received, answers.into());
    let result = gui_console::run_install(
        kit.argv(form_input),
        secrets,
        Run {
            events,
            wake: Arc::new(|| {}),
            installer: stub_installer(Arc::clone(&seen)),
            exe_dir: Some(kit.dir.path().to_path_buf()),
            elevated: false,
        },
        PLang::Ru,
    );
    let (stages, questions) = window.join().unwrap();
    let seen = seen.lock().unwrap().clone();
    (result, stages, questions, seen)
}

#[test]
fn window_install_runs_the_cli_path_with_the_fingerprint_confirmed_by_button() {
    let kit = Kit::new();
    let form_input = input("203.0.113.10", "22", "root", Auth::Password);
    let secrets = Secrets {
        password: Some(SecretString::new("pw-planted".into())),
        passphrase: None,
    };
    let (result, stages, questions, seen) =
        run_window_install(&kit, &form_input, secrets, vec![Reply::Accept]);
    let body = result.unwrap();
    assert_eq!(body["device_id"], DEVICE);
    assert_eq!(body["enrolled"], false);
    assert_eq!(
        questions,
        [Question::HostKey {
            fingerprint: FP.into()
        }]
    );
    assert_eq!(
        stages,
        [
            Stage::Connecting,
            Stage::Checking,
            Stage::Installing,
            Stage::Configuring
        ]
    );
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].password.as_deref(), Some("pw-planted"));
    assert!(!seen[0].identity && seen[0].fingerprint.is_none());
    // Same result files and pin as the CLI; no secret in the result.
    let state = kit.dir.path().join("state");
    let pins = std::fs::read_to_string(state.join("fingerprints.json")).unwrap();
    assert!(pins.contains(FP));
    let all = format!("{body}{pins}");
    assert!(!all.contains("pw-planted") && !all.contains("invitation-planted"));
    // The invitation file is written for enroll, as by the CLI.
    assert!(state.join(DEVICE).join("invitation").is_file());
}

#[test]
fn window_install_stops_when_the_key_is_not_confirmed_and_pins_nothing() {
    let kit = Kit::new();
    let form_input = input("203.0.113.10", "22", "root", Auth::Password);
    let secrets = Secrets {
        password: Some(SecretString::new("pw".into())),
        passphrase: None,
    };
    let (result, stages, _, _) =
        run_window_install(&kit, &form_input, secrets, vec![Reply::Reject]);
    assert_eq!(result.unwrap_err().code, ErrorCode::HostKeyUnconfirmed);
    assert!(stages.is_empty());
    assert!(!kit
        .dir
        .path()
        .join("state")
        .join("fingerprints.json")
        .exists());
}

#[test]
fn window_install_without_a_password_is_auth_missing_before_connecting() {
    let kit = Kit::new();
    let form_input = input("203.0.113.10", "22", "root", Auth::Password);
    let (result, _, questions, seen) =
        run_window_install(&kit, &form_input, Secrets::default(), vec![]);
    assert_eq!(result.unwrap_err().code, ErrorCode::AuthMissing);
    assert!(questions.is_empty() && seen.is_empty());
}

#[test]
fn a_bad_argument_list_is_internal_not_a_panic() {
    let argv: Vec<OsString> = ["aegis-tray", "own-server", "install"]
        .iter()
        .map(OsString::from)
        .collect();
    match gui_console::parse_install(argv, PLang::En) {
        Err(error) => assert_eq!(error.code, ErrorCode::Internal),
        Ok(_) => panic!("incomplete arguments were accepted"),
    }
}

// ---------------------------------------------------------------- screen

fn ok_body(enrolled: bool, dir: &Path) -> Value {
    json!({"ok": true, "device_id": DEVICE, "dir": dir, "enrolled": enrolled})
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
            Button::Devices,
            Button::Certificates,
            Button::NameDevice,
            Button::Revoke,
            Button::Install,
            Button::Close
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
    screen.service_install_finished(Outcome::Done);
    assert_eq!(screen.phase, Phase::Finished);
    assert_eq!(screen.view().buttons, [Button::Close]);
    assert!(screen
        .view()
        .stages
        .iter()
        .all(|(_, mark)| *mark == Mark::Done));
}

#[test]
fn screen_failure_returns_to_the_form_with_the_code_and_the_failed_stage() {
    let mut screen = Screen::new(Lang::En, true, false);
    screen.submit(Ok(()));
    screen.on_event(Event::Stage(Stage::Checking));
    let error = ProvisionError::new(ErrorCode::AuthFailed, "", PLang::En);
    screen.finished(Err(error), Path::new("/pd"));
    let view = screen.view();
    assert_eq!(screen.phase, Phase::Form);
    assert!(view.form_enabled);
    assert!(view.status.ends_with("(auth_failed)"), "{}", view.status);
    assert_eq!(view.stages[1].1, Mark::Failed);
    assert_eq!(view.tone, Tone::Error);
}

#[test]
fn screen_existing_and_sudo_questions_reach_the_worker() {
    let mut screen = Screen::new(Lang::Ru, true, false);
    screen.submit(Ok(()));
    let (reply, answered) = mpsc::channel();
    screen.on_event(Event::Ask(Question::Existing, reply));
    assert_eq!(
        screen.view().buttons,
        [Button::Update, Button::Reuse, Button::Cancel]
    );
    screen.on_button(Button::Reuse);
    assert!(matches!(answered.try_recv(), Ok(Reply::Reuse)));

    let (reply, answered) = mpsc::channel();
    screen.on_event(Event::Ask(Question::SudoPassword, reply));
    let view = screen.view();
    assert!(view.password_enabled && !view.form_enabled);
    assert_eq!(
        screen.on_button(Button::Continue),
        Command::ReadSudoPassword
    );
    screen.sudo_password(Some(SecretString::new("sudo".into())));
    assert!(matches!(answered.try_recv(), Ok(Reply::Secret(secret)) if secret.expose() == "sudo"));

    let (reply, answered) = mpsc::channel();
    screen.on_event(Event::Ask(Question::SudoPassword, reply));
    screen.sudo_password(None);
    assert!(matches!(answered.try_recv(), Ok(Reply::Reject)));

    let (reply, answered) = mpsc::channel();
    screen.on_event(Event::Ask(
        Question::HostKey {
            fingerprint: FP.into(),
        },
        reply,
    ));
    screen.on_button(Button::Cancel);
    assert!(matches!(answered.try_recv(), Ok(Reply::Reject)));

    // A question to a window that is not installing is dropped: "no".
    let mut idle = Screen::new(Lang::Ru, true, false);
    let (reply, answered) = mpsc::channel();
    idle.on_event(Event::Ask(Question::Existing, reply));
    assert_eq!(idle.phase, Phase::Form);
    assert!(answered.recv().is_err());
    // A window closed mid-question drops the sender: the worker hears "no".
    let (reply, answered) = mpsc::channel();
    screen.on_event(Event::Ask(Question::Existing, reply));
    drop(screen);
    assert!(answered.recv().is_err());
}

#[test]
fn screen_next_steps_depend_on_the_client_and_the_service() {
    let dir = PathBuf::from("/pd/AEGIS-OwnServer").join(DEVICE);
    let mut missing = Screen::new(Lang::Ru, false, false);
    missing.submit(Ok(()));
    missing.finished(Ok(ok_body(false, &dir)), Path::new("/pd"));
    assert_eq!(missing.view().buttons, [Button::Close]);
    assert!(missing.view().status.contains("aegis-client.exe"));

    // The app sets its language once; texts follow it, as here.
    let mut elevated = Screen::new(Lang::Ru, true, true);
    elevated.submit(Ok(()));
    l10n::with(Lang::Ru, || {
        elevated.finished(Ok(ok_body(true, &dir)), Path::new("/pd"))
    });
    assert!(matches!(elevated.phase, Phase::Enrolled(_)));
    // The service exists: no second install from here.
    assert_eq!(elevated.view().buttons, [Button::Close]);
    assert!(!elevated.view().hash_visible);
    assert!(elevated.view().status.contains("Сервер установлен"));

    let joined = Screen::joined(
        Lang::En,
        screen::Device {
            machine_dir: dir.clone(),
            result_dir: dir,
        },
        false,
    );
    assert_eq!(
        joined.view().buttons,
        [Button::InstallService, Button::Close]
    );
    assert_eq!(joined.view().tone, Tone::Success);
}

#[test]
fn screen_buttons_are_bilingual_and_ids_round_trip() {
    for button in screen::ALL_BUTTONS {
        assert_eq!(Button::from_id(button.id()), Some(button));
        let en = l10n::with(Lang::En, || button.label());
        let ru = l10n::with(Lang::Ru, || button.label());
        assert_ne!(en, ru);
    }
    assert_eq!(
        l10n::with(Lang::Ru, || Button::Accept.label()),
        "Это мой сервер"
    );
    let en = Screen::new(Lang::En, true, false).view();
    let ru = Screen::new(Lang::Ru, true, false).view();
    assert_ne!(en.stages, ru.stages);
    assert!(ru.stages[0].0.ends_with("Подключаемся"));
    assert!(en.stages[4].0.ends_with("Connecting this device"));
}

// ---------------------------------------------------------------- invite

fn package_value(token: &str, device: &str) -> Value {
    json!({
        "bundle": {
            "bundle.json": "{\"schema\":\"aegis_device_bundle_v4\"}",
            "device-ca.pem": "-----BEGIN CERTIFICATE-----\nDEVICE\n-----END CERTIFICATE-----\n",
            "inner-ca.pem": "-----BEGIN CERTIFICATE-----\nINNER\n-----END CERTIFICATE-----\n",
            "outer-ca.pem": "-----BEGIN CERTIFICATE-----\nOUTER\n-----END CERTIFICATE-----\n",
        },
        "device_id": device,
        "invitation": token,
        "schema": invite::SCHEMA,
    })
}

fn package_bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

#[test]
fn invitation_package_is_admitted_only_in_canonical_form() {
    let good = package_bytes(&package_value(TOKEN, DEVICE));
    let package = invite::parse(&good).unwrap();
    assert_eq!(package.device_id, DEVICE);
    assert_eq!(package.token().expose(), TOKEN);
    assert!(String::from_utf8_lossy(&package.members[0]).contains("aegis_device_bundle_v4"));
    assert!(String::from_utf8_lossy(&package.members[3]).contains("OUTER"));
    assert!(!format!("{package:?}").contains(TOKEN));
    let mut newline = good.clone();
    newline.push(b'\n');
    assert!(invite::parse(&newline).is_ok());
    newline.push(b'\n');
    assert_eq!(invite::parse(&newline).unwrap_err(), "invite_not_canonical");
    let pretty = serde_json::to_vec_pretty(&package_value(TOKEN, DEVICE)).unwrap();
    assert_eq!(invite::parse(&pretty).unwrap_err(), "invite_not_canonical");
    let mut extra = package_value(TOKEN, DEVICE);
    extra["note"] = json!("x");
    assert_eq!(
        invite::parse(&package_bytes(&extra)).unwrap_err(),
        "invite_not_canonical"
    );
    // A duplicate key re-encodes differently.
    let text = String::from_utf8(good.clone()).unwrap();
    let duplicated = text.replacen("\"device_id\"", "\"device_id\":\"x\",\"device_id\"", 1);
    assert_eq!(
        invite::parse(duplicated.as_bytes()).unwrap_err(),
        "invite_not_canonical"
    );
    let mut schema = package_value(TOKEN, DEVICE);
    schema["schema"] = json!("aegis_device_invite_v2");
    assert_eq!(
        invite::parse(&package_bytes(&schema)).unwrap_err(),
        "invite_schema_mismatch"
    );
    assert_eq!(
        invite::parse(&package_bytes(&package_value(TOKEN, "../evil"))).unwrap_err(),
        "invite_device_id_invalid"
    );
    let upper = TOKEN.to_uppercase();
    for token in [&TOKEN[1..], upper.as_str(), "zz"] {
        assert_eq!(
            invite::parse(&package_bytes(&package_value(token, DEVICE))).unwrap_err(),
            "invite_token_invalid",
            "{token}"
        );
    }
    let mut private = package_value(TOKEN, DEVICE);
    private["bundle"]["inner-ca.pem"] = json!("-----BEGIN PRIVATE KEY-----\n");
    assert_eq!(
        invite::parse(&package_bytes(&private)).unwrap_err(),
        "invite_bundle_member_invalid"
    );
    let mut empty = package_value(TOKEN, DEVICE);
    empty["bundle"]["bundle.json"] = json!("");
    assert_eq!(
        invite::parse(&package_bytes(&empty)).unwrap_err(),
        "invite_bundle_member_invalid"
    );
    let mut missing = package_value(TOKEN, DEVICE);
    missing["bundle"]
        .as_object_mut()
        .unwrap()
        .remove("device-ca.pem");
    assert_eq!(
        invite::parse(&package_bytes(&missing)).unwrap_err(),
        "invite_not_canonical"
    );
    let oversized = vec![b' '; invite::MAX_PACKAGE_BYTES + 1];
    assert_eq!(invite::parse(&oversized).unwrap_err(), "invite_oversized");
    assert!(invite::has_extension(Path::new(
        "C:/Users/x/Downloads/Друг.AEGIS-INVITE"
    )));
    assert!(!invite::has_extension(Path::new("invite.json")));
    for code in [
        "invite_not_canonical",
        "invite_token_invalid",
        "invite_already_staged",
        "invite_stage_failed",
    ] {
        assert_ne!(
            l10n::with(Lang::En, || invite::text(code)),
            l10n::with(Lang::Ru, || invite::text(code))
        );
    }
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[cfg(unix)]
#[test]
fn invitation_is_staged_as_a_private_own_server_result() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().join("AEGIS-Join");
    let package = invite::parse(&package_bytes(&package_value(TOKEN, DEVICE))).unwrap();
    let dir = invite::stage(&package, &base, false).unwrap();
    assert_eq!(dir, base.join(DEVICE));
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(
        std::fs::read_to_string(dir.join("invitation")).unwrap(),
        TOKEN
    );
    assert_eq!(mode(&dir.join("invitation")), 0o600);
    for name in invite::MEMBERS {
        assert!(dir.join("bundle").join(name).is_file(), "{name}");
    }
    let result: Value =
        serde_json::from_slice(&std::fs::read(dir.join("result.json")).unwrap()).unwrap();
    assert_eq!(result["device_id"], DEVICE);
    assert_eq!(result["product_mode"], "full-wide-tun");
    assert!(!result.to_string().contains(TOKEN));

    // The same file again (after a failed join) refreshes the directory.
    invite::shred_staged(&dir);
    assert!(!dir.join("invitation").exists());
    assert_eq!(invite::stage(&package, &base, false).unwrap(), dir);
    assert_eq!(
        std::fs::read_to_string(dir.join("invitation")).unwrap(),
        TOKEN
    );

    // A directory of something else under the same name is not touched.
    let other = base.join("own-other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("result.json"), b"{\"device_id\":\"x\"}").unwrap();
    let foreign = invite::parse(&package_bytes(&package_value(TOKEN, "own-other"))).unwrap();
    assert_eq!(
        invite::stage(&foreign, &base, false).unwrap_err(),
        "invite_already_staged"
    );
    assert_eq!(
        std::fs::read(other.join("result.json")).unwrap(),
        b"{\"device_id\":\"x\"}"
    );
}

#[cfg(unix)]
#[test]
fn elevated_enroll_adopts_a_user_result_into_the_machine_directory() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().join("machine");
    let package = invite::parse(&package_bytes(&package_value(TOKEN, DEVICE))).unwrap();
    let source = invite::stage(&package, &temp.path().join("user"), false).unwrap();
    let target =
        crate::own_server::adopt_result_dir(&source, &base, DEVICE, false, PLang::Ru).unwrap();
    assert_eq!(target, base.join(DEVICE));
    for name in invite::MEMBERS {
        assert_eq!(
            std::fs::read(target.join("bundle").join(name)).unwrap(),
            std::fs::read(source.join("bundle").join(name)).unwrap()
        );
    }
    assert_eq!(
        std::fs::read_to_string(target.join("invitation")).unwrap(),
        TOKEN
    );
    assert_eq!(mode(&target.join("invitation")), 0o600);
    // The source keeps its copy until the enrollment is decided.
    assert!(source.join("invitation").is_file());
    // A rerun reuses the directory, refreshes public files and copies the
    // invitation only when the target has none.
    std::fs::write(target.join("invitation"), b"kept").unwrap();
    std::fs::write(target.join("bundle").join("bundle.json"), b"stale").unwrap();
    let again =
        crate::own_server::adopt_result_dir(&source, &base, DEVICE, false, PLang::Ru).unwrap();
    assert_eq!(again, target);
    assert_eq!(std::fs::read(target.join("invitation")).unwrap(), b"kept");
    assert_ne!(
        std::fs::read(target.join("bundle").join("bundle.json")).unwrap(),
        b"stale"
    );
    // Another device under that name, or a bad id, is refused.
    // (private like an earlier copy, so only the device check can refuse it).
    let foreign = base.join("own-foreign");
    std::fs::create_dir_all(&foreign).unwrap();
    std::fs::set_permissions(
        &foreign,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    std::fs::write(foreign.join("result.json"), b"{\"device_id\":\"x\"}").unwrap();
    let refused =
        crate::own_server::adopt_result_dir(&source, &base, "own-foreign", false, PLang::Ru);
    let refused = refused.unwrap_err();
    assert_eq!(refused.code, ErrorCode::EnrollFailed);
    assert_eq!(refused.detail, "adopt-exists");
    assert!(!foreign.join("invitation").exists());
    assert!(!foreign.join("bundle").exists());
    let refused = crate::own_server::adopt_result_dir(&source, &base, "../x", false, PLang::Ru);
    assert_eq!(refused.unwrap_err().code, ErrorCode::EnrollFailed);
}

// --------------------------------------------------------------- command

/// `CommandLineToArgvW` rules for arguments after the program name, as the
/// Rust and C runtimes parse them.
fn split_windows(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let mut arg = String::new();
        let mut quoted = false;
        while i < chars.len() && (quoted || (chars[i] != ' ' && chars[i] != '\t')) {
            let mut backslashes = 0;
            while i < chars.len() && chars[i] == '\\' {
                backslashes += 1;
                i += 1;
            }
            if i < chars.len() && chars[i] == '"' {
                arg.extend(std::iter::repeat_n('\\', backslashes / 2));
                if backslashes % 2 == 1 {
                    arg.push('"');
                } else if quoted && i + 1 < chars.len() && chars[i + 1] == '"' {
                    arg.push('"');
                    i += 1;
                } else {
                    quoted = !quoted;
                }
                i += 1;
            } else {
                arg.extend(std::iter::repeat_n('\\', backslashes));
                if i < chars.len() && (quoted || (chars[i] != ' ' && chars[i] != '\t')) {
                    arg.push(chars[i]);
                    i += 1;
                }
            }
        }
        args.push(arg);
    }
    args
}

#[test]
fn elevated_arguments_survive_windows_command_line_parsing() {
    let samples = [
        "plain",
        r"C:\ProgramData\AEGIS-v1",
        r"C:\Users\Иван Петров\AppData\Local\AEGIS-OwnServer\own-1",
        r"C:\dir with space\",
        r#"quote"inside"#,
        r#"trailing\\"#,
        r#"a\\"b"#,
        "",
        "\ttab",
    ];
    for sample in samples {
        let quoted = command::quote_arg(sample).unwrap();
        assert_eq!(split_windows(&quoted), [sample], "{quoted}");
    }
    assert_eq!(command::quote_arg("nul\0inside"), None);
    let args: Vec<OsString> = samples.iter().map(OsString::from).collect();
    let line = command::parameters(&args).unwrap();
    assert_eq!(split_windows(&line), samples);
}

#[test]
fn elevated_verbs_are_existing_cli_commands() {
    let root = PathBuf::from(r"C:\ProgramData\AEGIS-v1");
    let text = |verb: &Verb| -> Vec<String> {
        verb.args()
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    };
    assert_eq!(
        text(&Verb::Connect { root: root.clone() }),
        ["client", "connect", "--root", r"C:\ProgramData\AEGIS-v1"]
    );
    assert_eq!(
        text(&Verb::Disconnect { root: root.clone() }),
        ["client", "disconnect", "--root", r"C:\ProgramData\AEGIS-v1"]
    );
    assert_eq!(
        text(&Verb::Enroll {
            dir: PathBuf::from("D"),
            lang: Lang::Ru
        }),
        ["own-server", "enroll", "--dir", "D", "--lang", "ru"]
    );
    let install = Verb::InstallService {
        kit: PathBuf::from("K"),
        manifest_sha256: "a".repeat(64),
        config: PathBuf::from("C"),
        bundle: PathBuf::from("B"),
        root,
    };
    let args = text(&install);
    assert_eq!(&args[..2], ["client", "install"]);
    assert!(args.ends_with(&["--service".to_owned(), "--start".to_owned()]));
    assert!(args.contains(&"--device-online-bundle".to_owned()));
    let codes: std::collections::BTreeSet<_> = [
        Verb::Connect {
            root: PathBuf::new(),
        }
        .code(),
        Verb::Disconnect {
            root: PathBuf::new(),
        }
        .code(),
        Verb::Enroll {
            dir: PathBuf::new(),
            lang: Lang::En,
        }
        .code(),
        install.code(),
    ]
    .into();
    assert_eq!(codes.len(), 4);
    assert!(
        install.timeout_ms()
            >= Verb::Connect {
                root: PathBuf::new()
            }
            .timeout_ms()
    );
}

#[test]
fn installation_root_comes_from_the_services_own_command_line() {
    let command_line = r#""C:\ProgramData\AEGIS-v1\bin\aegis-client.exe" --config "C:\ProgramData\AEGIS-v1\config\aegis.toml" --windows-service"#;
    assert_eq!(
        command::root_from_service_command(command_line),
        Some(PathBuf::from(r"C:\ProgramData\AEGIS-v1"))
    );
    let upper = r#""D:\AEGIS Test\BIN\AEGIS-CLIENT.EXE" --config x --windows-service"#;
    assert_eq!(
        command::root_from_service_command(upper),
        Some(PathBuf::from(r"D:\AEGIS Test"))
    );
    for refused in [
        r#"C:\ProgramData\AEGIS-v1\bin\aegis-client.exe --config x --windows-service"#,
        r#""C:\ProgramData\AEGIS-v1\bin\aegis-client.exe" --config x"#,
        r#""C:\ProgramData\AEGIS-v1\bin\other.exe" --config x --windows-service"#,
        r#""relative\bin\aegis-client.exe" --config x --windows-service"#,
        r#""\bin\aegis-client.exe" --config x --windows-service"#,
        "",
    ] {
        assert_eq!(
            command::root_from_service_command(refused),
            None,
            "{refused}"
        );
    }
}

#[test]
fn winctl_is_the_installed_copy_first_then_the_kit_copy() {
    let root = PathBuf::from("/root");
    let kit = PathBuf::from("/kit");
    let both = command::winctl_path(Some(&root), Some(&kit), |_| true);
    assert_eq!(both, Some(root.join("bin").join("aegis-winctl.exe")));
    let kit_only = command::winctl_path(Some(&root), Some(&kit), |path| path.starts_with("/kit"));
    assert_eq!(kit_only, Some(kit.join("aegis-winctl.exe")));
    assert_eq!(command::winctl_path(None, None, |_| true), None);
    assert_eq!(
        command::winctl_path(Some(&root), Some(&kit), |_| false),
        None
    );
}

#[test]
fn elevated_outcomes_are_codes_and_bilingual_sentences() {
    assert_eq!(command::outcome_from_exit(0), Outcome::Done);
    assert_eq!(command::outcome_from_exit(2), Outcome::Failed(2));
    assert_eq!(command::outcome_from_start_error(1223), Outcome::Declined);
    assert_eq!(
        command::outcome_from_start_error(2),
        Outcome::StartFailed(2)
    );
    for (outcome, code) in [
        (Outcome::Done, "ok"),
        (Outcome::Declined, "uac_declined"),
        (Outcome::Failed(1), "exit_1"),
        (Outcome::TimedOut, "timed_out"),
        (Outcome::StartFailed(5), "start_failed_5"),
        (Outcome::Missing, "winctl_missing"),
    ] {
        assert_eq!(outcome.code(), code);
        let en = l10n::with(Lang::En, || outcome.text("connect"));
        let ru = l10n::with(Lang::Ru, || outcome.text("connect"));
        assert_ne!(en, ru);
    }
    assert_eq!(
        command::normalize_sha256(&format!(" {} ", "AB".repeat(32))),
        Some("ab".repeat(32))
    );
    assert_eq!(command::normalize_sha256("ab"), None);
    assert_eq!(command::normalize_sha256(&"zz".repeat(32)), None);
    let taken = |path: &Path| path.ends_with("AEGIS-v1") || path.ends_with("AEGIS-v2");
    assert_eq!(
        command::free_root(Path::new("/pd"), taken),
        Some(PathBuf::from("/pd/AEGIS-v3"))
    );
}

// ------------------------------------------------------------- autostart

#[test]
fn autostart_value_starts_this_executable_quoted() {
    let exe = Path::new(r"C:\Program Files\AEGIS\aegis-tray.exe");
    let value = autostart::run_value(exe).unwrap();
    assert_eq!(
        value,
        r#""C:\Program Files\AEGIS\aegis-tray.exe" --autostart"#
    );
    assert_eq!(
        split_windows(&value)[0],
        r"C:\Program Files\AEGIS\aegis-tray.exe"
    );
    assert!(autostart::is_ours(
        &value.to_uppercase().replace("--AUTOSTART", "--autostart"),
        exe
    ));
    assert!(!autostart::is_ours(r#""C:\other.exe" --autostart"#, exe));
    assert_eq!(autostart::run_value(Path::new("relative.exe")), None);
    assert_eq!(autostart::run_value(Path::new(r#"C:\a"b.exe"#)), None);
}

// ------------------------------------------------------------------ icon

#[test]
fn tray_icon_is_the_owl_in_five_sizes_and_tints_without_touching_alpha() {
    let entries = icon::parse(icon::TRAY_ICO).unwrap();
    let sizes: Vec<u32> = entries.iter().map(|entry| entry.size).collect();
    assert_eq!(sizes, [16, 20, 24, 32, 48]);
    assert_eq!(icon::pick(&entries, 16).unwrap().size, 16);
    assert_eq!(icon::pick(&entries, 18).unwrap().size, 20);
    assert_eq!(icon::pick(&entries, 64).unwrap().size, 48);
    let image = icon::pick(&entries, 32).unwrap().bytes;
    assert_eq!(icon::tinted(image, Tint::Normal), image);
    let grey = icon::tinted(image, Tint::Grey);
    let alert = icon::tinted(image, Tint::Alert);
    let busy = icon::tinted(image, Tint::Busy);
    assert_eq!(grey.len(), image.len());
    assert_eq!(&grey[..40], &image[..40]);
    let pixels = 40..40 + 32 * 32 * 4;
    let mut changed = false;
    for ((g, a), o) in grey[pixels.clone()]
        .chunks_exact(4)
        .zip(alert[pixels.clone()].chunks_exact(4))
        .zip(image[pixels.clone()].chunks_exact(4))
    {
        assert!(g[0] == g[1] && g[1] == g[2]);
        assert_eq!(g[3], o[3]);
        assert_eq!(a[3], o[3]);
        changed |= a != o;
    }
    assert!(changed);
    assert_ne!(busy, alert);
    // The AND mask after the pixels is untouched.
    assert_eq!(grey[pixels.end..], image[pixels.end..]);
    // Damaged files refuse instead of reading out of bounds.
    assert!(icon::parse(&icon::TRAY_ICO[..30]).is_err());
    assert!(icon::parse(b"\0\0\x02\0\x01\0").is_err());
    let png = b"\x89PNG\r\n\x1a\nrest";
    assert_eq!(icon::tinted(png, Tint::Alert), png);
}

// ---------------------------------------------------------------- report

#[test]
fn shared_log_holds_codes_and_numbers_only() {
    let mut history = History::default();
    history.push(1, "connect", "ok");
    history.push(2, "own_server_install", "auth_failed");
    history.push(3, "join", r"C:\Users\Bob\Downloads\x.aegis-invite");
    history.push(4, "connect", "203.0.113.10");
    for n in 0..30 {
        history.push(10 + n, "disconnect", "exit_1");
    }
    let input = report::Input {
        app_version: "0.1.0",
        windows: Some((10, 0, 26100)),
        lang: "ru",
        view: view(
            Status::Error,
            Reason::Crashed {
                win32: 1066,
                service: 7,
            },
        ),
        service: Some(ServiceSnapshot {
            exists: true,
            state_code: 1,
            win32_exit_code: 1066,
            service_exit_code: 7,
        }),
        persistent_blocks: Some(2),
        elevated: false,
        autostart: true,
        root_known: true,
        winctl_present: true,
        client_present: true,
        server_packages: 2,
        history: &history,
        generated_unix: 99,
    };
    let value = report::build(&input);
    let keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "app_version",
            "autostart",
            "client_present",
            "elevated",
            "generated",
            "history",
            "installation_found",
            "lang",
            "persistent_blocks",
            "relay_health",
            "schema",
            "server_packages",
            "service",
            "status",
            "winctl_present",
            "windows"
        ]
    );
    assert_eq!(value["status"], "service_failed");
    assert_eq!(value["schema"], report::SCHEMA);
    assert_eq!(value["history"].as_array().unwrap().len(), report::HISTORY);
    let text = report::render(&input);
    for forbidden in ["\\", "203.0.113", "Bob", "aegis-invite", "SHA256:", "own-"] {
        assert!(!text.contains(forbidden), "{forbidden}");
    }
    let mut short = History::default();
    short.push(1, "join", "C:/x");
    short.push(2, "join", "");
    assert_eq!(short.last().unwrap().result, "unknown");
}

// ------------------------------------------------------------------ l10n

#[test]
fn language_follows_the_windows_display_language() {
    assert_eq!(l10n::from_langid(0x0419), Lang::Ru);
    assert_eq!(l10n::from_langid(0x0819), Lang::Ru);
    assert_eq!(l10n::from_langid(0x0409), Lang::En);
    assert_eq!(l10n::from_langid(0x0422), Lang::En);
    assert_eq!(l10n::from_arg("RU"), Some(Lang::Ru));
    assert_eq!(l10n::from_arg("de"), None);
    assert_eq!(
        l10n::with(Lang::Ru, || l10n::tr("Quit AEGIS", "Выход")),
        "Выход"
    );
    assert_eq!(
        l10n::with(Lang::En, || l10n::tr("Quit AEGIS", "Выход")),
        "Quit AEGIS"
    );
    assert_eq!(l10n::provision(Lang::Ru), PLang::Ru);
    assert_eq!(l10n::code(Lang::En), "en");
}
