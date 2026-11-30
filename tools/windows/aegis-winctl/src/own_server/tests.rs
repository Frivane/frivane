//! Own-server command tests. The SSH session is replaced by a stub installer
//! and the console by a scripted one, so every rule here runs without a
//! server: argument parsing, refusal without auth, no-echo prompts, host-key
//! pinning, secret wiping, error mapping, result files and enrollment.

use super::console::{read_line_bounded, secret_from_line, Console, LINE_LIMIT};
use super::*;
use clap::Parser;
use std::collections::VecDeque;

const FP: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
#[cfg_attr(not(unix), allow(dead_code))]
const OTHER_FP: &str = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
const PUB_HEX: &str = "0101010101010101010101010101010101010101010101010101010101010101";
const DEVICE: &str = "own-0011223344556677";

#[derive(Default)]
struct Script {
    interactive: bool,
    secrets: VecDeque<String>,
    answers: VecDeque<String>,
    said: Vec<String>,
    secret_prompts: Vec<String>,
    answer_prompts: Vec<String>,
}

struct FakeConsole(Arc<Mutex<Script>>);

impl Console for FakeConsole {
    fn interactive(&self) -> bool {
        self.0.lock().unwrap().interactive
    }
    fn say(&mut self, text: &str) {
        self.0.lock().unwrap().said.push(text.to_owned());
    }
    fn secret(&mut self, prompt: &str) -> io::Result<Option<SecretString>> {
        let mut script = self.0.lock().unwrap();
        if !script.interactive {
            return Ok(None);
        }
        script.secret_prompts.push(prompt.to_owned());
        Ok(script.secrets.pop_front().map(SecretString::new))
    }
    fn answer(&mut self, prompt: &str) -> io::Result<Option<String>> {
        let mut script = self.0.lock().unwrap();
        if !script.interactive {
            return Ok(None);
        }
        script.answer_prompts.push(prompt.to_owned());
        Ok(script.answers.pop_front())
    }
}

fn script(interactive: bool, secrets: &[&str], answers: &[&str]) -> Arc<Mutex<Script>> {
    Arc::new(Mutex::new(Script {
        interactive,
        secrets: secrets.iter().map(|s| s.to_string()).collect(),
        answers: answers.iter().map(|s| s.to_string()).collect(),
        ..Script::default()
    }))
}

/// What one installer call saw. Copies are test-only. Some fields are read
/// only by the Unix tests (real ssh-keygen keys, file modes).
#[derive(Clone, Debug, Default)]
#[cfg_attr(not(unix), allow(dead_code))]
struct Seen {
    password: Option<String>,
    identity: bool,
    passphrase: Option<String>,
    fingerprint: Option<String>,
    choose: bool,
    existing: Option<ExistingIntent>,
    invite_only: bool,
    carriers: Option<Carriers>,
}

type Calls = Arc<Mutex<Vec<Seen>>>;

fn seen(request: &InstallRequest) -> Seen {
    Seen {
        password: request.password.as_ref().map(|s| s.expose().to_owned()),
        identity: request.identity_pem.is_some(),
        passphrase: request.passphrase.as_ref().map(|s| s.expose().to_owned()),
        fingerprint: request.fingerprint.clone(),
        choose: request.choose_existing.is_some(),
        existing: Some(request.existing),
        invite_only: request.invite_only,
        carriers: request.carriers,
    }
}

fn outcome() -> Outcome {
    Outcome {
        fingerprint: FP.into(),
        device_id: DEVICE.into(),
        digest: "d".repeat(64),
        advertise: "203.0.113.10".into(),
        relay_port: 443,
        enroll_port: 9445,
        product_mode: "socks-only".into(),
        decision: "install".into(),
        carriers: "tcp-only".into(),
        macos_packet: false,
        profile: br#"{"schema":"aegis_device_bundle_v4"}"#.to_vec(),
        ca_pem: b"-----BEGIN CERTIFICATE-----\n".to_vec(),
        invitation: SecretString::new("invitation-planted-secret".into()),
        completion_warning: None,
    }
}

/// An installer that records each call and answers from a list.
fn stub(calls: &Calls, answers: Vec<Result<Outcome, ErrorCode>>) -> Installer {
    let calls = Arc::clone(calls);
    let answers = Mutex::new(VecDeque::from(answers));
    Box::new(move |request: &mut InstallRequest| {
        calls.lock().unwrap().push(seen(request));
        let next = answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(ErrorCode::Internal));
        next.map_err(|code| ProvisionError::new(code, "", request.lang))
    })
}

/// Confirms the host key through the request's own callback first, the way
/// the SSH handler does on first sight.
fn confirming_stub(calls: &Calls, answers: Vec<Result<Outcome, ErrorCode>>) -> Installer {
    let inner = stub(calls, answers);
    Box::new(move |request: &mut InstallRequest| {
        if request.fingerprint.is_none() {
            let confirm = request.confirm_host_key.clone().unwrap();
            if !confirm(FP) {
                return Err(ProvisionError::new(
                    ErrorCode::HostKeyUnconfirmed,
                    FP,
                    request.lang,
                ));
            }
        }
        inner(request)
    })
}

struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("x86.aegis"), b"x86-package").unwrap();
        fs::write(dir.path().join("arm.aegis"), b"arm-package").unwrap();
        fs::write(dir.path().join("own.pub"), PUB_HEX).unwrap();
        Self { dir }
    }
    fn path(&self, name: &str) -> String {
        self.dir.path().join(name).to_string_lossy().into_owned()
    }
    fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }
    /// install arguments with packages, key and state; `extra` appended.
    fn install(&self, extra: &[&str]) -> OwnServerArgs {
        let mut argv = vec![
            "install".to_owned(),
            "--host".into(),
            "203.0.113.10".into(),
            "--user".into(),
            "root".into(),
            "--package".into(),
            self.path("x86.aegis"),
            "--package".into(),
            self.path("arm.aegis"),
            "--pubkey".into(),
            self.path("own.pub"),
            "--state-dir".into(),
            self.state().to_string_lossy().into_owned(),
            "--no-enroll".into(),
        ];
        argv.extend(extra.iter().map(|s| s.to_string()));
        parse(&argv.iter().map(String::as_str).collect::<Vec<_>>())
    }
}

/// `aegis-winctl own-server …` as the CLI parses it. A local parser, so the
/// same tests also build inside aegis-tray, which has no `Cli`.
#[derive(Parser)]
struct TestCli {
    #[command(subcommand)]
    command: TestTop,
}

#[derive(clap::Subcommand)]
enum TestTop {
    OwnServer(OwnServerArgs),
}

fn parse(args: &[&str]) -> OwnServerArgs {
    let mut argv = vec!["aegis-winctl", "own-server"];
    argv.extend_from_slice(args);
    let TestTop::OwnServer(args) = TestCli::try_parse_from(argv).unwrap().command;
    args
}

fn test_env(console: &Arc<Mutex<Script>>, stdin: &[u8], installer: Installer) -> Env {
    Env {
        console: Arc::new(Mutex::new(Box::new(FakeConsole(Arc::clone(console))))),
        stdin: Box::new(io::Cursor::new(stdin.to_vec())),
        installer,
        exe_dir: None,
        elevated: false,
    }
}

fn code_of(result: Result<Value, ProvisionError>) -> ErrorCode {
    match result {
        Ok(value) => panic!("expected an error, got {value}"),
        Err(error) => error.code,
    }
}

fn everything_said(console: &Arc<Mutex<Script>>) -> String {
    let script = console.lock().unwrap();
    let mut all = script.said.join("\n");
    all.push_str(&script.secret_prompts.join("\n"));
    all.push_str(&script.answer_prompts.join("\n"));
    all
}

#[cfg(unix)]
fn ssh_keygen(dir: &Path, name: &str, passphrase: &str) -> PathBuf {
    let path = dir.join(name);
    let status = std::process::Command::new("ssh-keygen")
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            passphrase,
            "-C",
            "own-server-test",
            "-f",
        ])
        .arg(&path)
        .status()
        .expect("ssh-keygen is required for the key tests");
    assert!(status.success());
    path
}

#[test]
fn arguments_parse_and_secrets_have_no_command_line_option() {
    let args = parse(&[
        "install",
        "--host",
        "203.0.113.10",
        "--user",
        "root",
        "--key",
        "/k",
        "--port",
        "2222",
    ]);
    let OwnServerCommand::Install(install) = args.command else {
        panic!("install expected");
    };
    assert_eq!(install.port, "2222");
    assert_eq!(install.key.as_deref(), Some(Path::new("/k")));
    assert_eq!(install.lang, "ru");
    assert_eq!(install.existing, "ask");
    assert!(!install.password_stdin);
    for secret_flag in [
        "--password",
        "--passphrase",
        "--sudo-password",
        "--invitation",
    ] {
        let argv = [
            "aegis-winctl",
            "own-server",
            "install",
            "--host",
            "h",
            "--user",
            "u",
            secret_flag,
            "x",
        ];
        assert!(
            TestCli::try_parse_from(argv).is_err(),
            "{secret_flag} must not exist"
        );
    }
    let enroll = parse(&["enroll", "--dir", "/state/own-1"]);
    assert!(matches!(enroll.command, OwnServerCommand::Enroll(_)));
}

#[test]
fn refusal_without_auth_never_connects() {
    let fixture = Fixture::new();
    let console = script(false, &[], &[]);
    let calls = Calls::default();
    let mut env = test_env(&console, b"", stub(&calls, vec![Ok(outcome())]));
    let error = execute(fixture.install(&[]), &mut env).unwrap_err();
    assert_eq!(error.code, ErrorCode::AuthMissing);
    assert_eq!(error.to_string(), "Нужен пароль или приватный ключ.");
    assert!(calls.lock().unwrap().is_empty());
    assert!(!fixture.state().join("fingerprints.json").exists());
}

#[test]
fn key_and_stdin_password_together_are_ambiguous() {
    let fixture = Fixture::new();
    let console = script(true, &["typed"], &[]);
    let calls = Calls::default();
    let mut env = test_env(&console, b"pw\n", stub(&calls, vec![Ok(outcome())]));
    let args = fixture.install(&["--key", "/nonexistent", "--password-stdin"]);
    assert_eq!(code_of(execute(args, &mut env)), ErrorCode::AuthAmbiguous);
    assert!(calls.lock().unwrap().is_empty());
    assert!(console.lock().unwrap().secret_prompts.is_empty());
}

#[test]
fn form_errors_come_before_any_secret_is_asked() {
    for (extra, code) in [
        (vec!["--host", "", "--user", "root"], ErrorCode::EmptyHost),
        (
            vec!["--host", "bad host", "--user", "root"],
            ErrorCode::EmptyHost,
        ),
        (
            vec!["--host", "h.example", "--user", "root", "--port", "abc"],
            ErrorCode::BadPort,
        ),
        (
            vec!["--host", "h.example", "--user", "root", "--port", "0"],
            ErrorCode::BadPort,
        ),
        (
            vec!["--host", "h.example", "--user", "r o"],
            ErrorCode::EmptyUser,
        ),
    ] {
        let console = script(true, &["pw"], &[]);
        let calls = Calls::default();
        let mut env = test_env(&console, b"", stub(&calls, vec![Ok(outcome())]));
        let mut argv = vec!["install"];
        argv.extend(extra);
        assert_eq!(code_of(execute(parse(&argv), &mut env)), code);
        assert!(console.lock().unwrap().secret_prompts.is_empty());
        assert!(calls.lock().unwrap().is_empty());
    }
}

fn package_error(result: Result<OfferedPackages, ProvisionError>) -> ProvisionError {
    match result {
        Ok(_) => panic!("packages were accepted"),
        Err(error) => error,
    }
}

#[test]
fn packages_and_signing_key_are_checked_before_connecting() {
    let fixture = Fixture::new();
    let lang = Lang::En;
    let missing = [PathBuf::from("/nonexistent/own.aegis")];
    assert_eq!(
        package_error(load_packages(&missing, None, lang)).code,
        ErrorCode::PackageInvalid
    );
    assert_eq!(
        package_error(load_packages(&[], None, lang)).detail,
        "count"
    );
    let three = [
        fixture.dir.path().join("x86.aegis"),
        fixture.dir.path().join("arm.aegis"),
        fixture.dir.path().join("x86.aegis"),
    ];
    assert_eq!(
        package_error(load_packages(&three, None, lang)).detail,
        "count"
    );
    assert!(matches!(
        load_packages(&three[..1], None, lang).unwrap(),
        OfferedPackages::One(bytes) if bytes == b"x86-package"
    ));
    // Next to the executable: the names the macOS app seals.
    fs::write(fixture.dir.path().join(PACKAGE_NAMES[0]), b"x").unwrap();
    fs::write(fixture.dir.path().join(PACKAGE_NAMES[1]), b"a").unwrap();
    fs::write(fixture.dir.path().join(PUBKEY_NAME), PUB_HEX).unwrap();
    assert!(matches!(
        load_packages(&[], Some(fixture.dir.path()), lang).unwrap(),
        OfferedPackages::Set(blobs) if blobs.len() == 2
    ));
    assert_eq!(
        load_pubkey(None, Some(fixture.dir.path()), lang).unwrap(),
        [1u8; 32]
    );
    fs::write(fixture.dir.path().join("bad.pub"), "zz").unwrap();
    let bad = fixture.dir.path().join("bad.pub");
    assert_eq!(
        load_pubkey(Some(&bad), None, lang).unwrap_err().code,
        ErrorCode::PackageSignature
    );
    assert_eq!(
        load_pubkey(None, None, lang).unwrap_err().code,
        ErrorCode::PackageSignature
    );

    let console = script(true, &["pw"], &[]);
    let calls = Calls::default();
    let mut env = test_env(&console, b"", stub(&calls, vec![Ok(outcome())]));
    let args = parse(&[
        "install",
        "--host",
        "h.example",
        "--user",
        "root",
        "--package",
        "/nonexistent",
    ]);
    assert_eq!(code_of(execute(args, &mut env)), ErrorCode::PackageInvalid);
    assert!(console.lock().unwrap().secret_prompts.is_empty());
    assert!(calls.lock().unwrap().is_empty());
}

#[test]
fn console_password_is_read_without_echo_and_only_the_library_sees_it() {
    let fixture = Fixture::new();
    let planted = "s3cret-planted-password";
    let console = script(true, &[planted], &["да"]);
    let calls = Calls::default();
    let mut env = test_env(
        &console,
        b"",
        confirming_stub(&calls, vec![Err(ErrorCode::AuthFailed)]),
    );
    let error = execute(fixture.install(&["--lang", "en"]), &mut env).unwrap_err();
    assert_eq!(error.code, ErrorCode::AuthFailed);
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].password.as_deref(), Some(planted));
    assert!(!calls[0].identity);
    let script_state = console.lock().unwrap();
    // The password went through the no-echo path; the visible path only
    // carried the host-key question.
    assert_eq!(script_state.secret_prompts.len(), 1);
    assert!(script_state.secret_prompts[0].contains("root@203.0.113.10"));
    assert_eq!(script_state.answer_prompts.len(), 1);
    drop(script_state);
    let shown = everything_said(&console);
    assert!(!shown.contains(planted));
    assert!(!failure_body(&error).to_string().contains(planted));
    assert!(!format!("{error:?}").contains(planted));
}

#[test]
fn stdin_password_is_one_line_and_bounded() {
    let lang = Lang::Ru;
    let read = |bytes: &[u8]| read_stdin_secret(&mut io::Cursor::new(bytes.to_vec()), lang);
    assert_eq!(read(b"pw\n").unwrap().expose(), "pw");
    assert_eq!(read(b"pw\r\n").unwrap().expose(), "pw");
    assert_eq!(read(b"pw").unwrap().expose(), "pw");
    assert_eq!(
        read(b"p\0w\n").unwrap_err().code,
        ErrorCode::PasswordInvalid
    );
    assert_eq!(
        read(&[0xff, 0xfe]).unwrap_err().code,
        ErrorCode::PasswordInvalid
    );
    assert_eq!(
        read(&vec![b'a'; LINE_LIMIT + 2]).unwrap_err().code,
        ErrorCode::PasswordInvalid
    );
    // A second line is not silently dropped: the library refuses a newline.
    let fixture = Fixture::new();
    let console = script(false, &[], &[]);
    let calls = Calls::default();
    let mut env = test_env(&console, b"one\ntwo\n", stub(&calls, vec![Ok(outcome())]));
    let args = fixture.install(&["--password-stdin", "--fingerprint", FP]);
    assert_eq!(code_of(execute(args, &mut env)), ErrorCode::PasswordInvalid);
    assert!(calls.lock().unwrap().is_empty());
}

#[test]
fn console_line_reader_is_bounded_and_strips_line_endings() {
    let feed = |bytes: Vec<u8>| {
        let mut bytes = VecDeque::from(bytes);
        read_line_bounded(move || Ok(bytes.pop_front()))
    };
    assert_eq!(feed(b"abc\nrest".to_vec()).unwrap(), b"abc");
    assert!(feed(vec![b'x'; LINE_LIMIT + 5]).is_err());
    assert_eq!(secret_from_line(b"pw\r\n".to_vec()).unwrap().expose(), "pw");
    assert!(secret_from_line(b"a\0b".to_vec()).is_err());
    assert!(secret_from_line(vec![0xc3]).is_err());
}

#[test]
fn first_sight_needs_an_explicit_yes_with_the_full_fingerprint_shown() {
    for (answer, accepted) in [
        ("да", true),
        ("Да", true),
        ("yes", true),
        ("y", true),
        ("нет", false),
        ("", false),
        ("ok", false),
    ] {
        let console = script(true, &[], &[answer]);
        let shared: SharedConsole =
            Arc::new(Mutex::new(Box::new(FakeConsole(Arc::clone(&console)))));
        assert_eq!(
            confirm_host_key(&shared, FP, Lang::Ru),
            accepted,
            "{answer}"
        );
        assert!(console
            .lock()
            .unwrap()
            .said
            .iter()
            .any(|line| line.contains(FP)));
    }
    let silent = script(false, &[], &["да"]);
    let shared: SharedConsole = Arc::new(Mutex::new(Box::new(FakeConsole(silent))));
    assert!(!confirm_host_key(&shared, FP, Lang::Ru));
}

#[test]
fn unconfirmed_key_stops_and_nothing_is_pinned() {
    let fixture = Fixture::new();
    let console = script(true, &["pw"], &["нет"]);
    let calls = Calls::default();
    let mut env = test_env(&console, b"", confirming_stub(&calls, vec![Ok(outcome())]));
    assert_eq!(
        code_of(execute(fixture.install(&[]), &mut env)),
        ErrorCode::HostKeyUnconfirmed
    );
    assert!(calls.lock().unwrap().is_empty());
    assert!(!fixture.state().join("fingerprints.json").exists());
}

#[cfg(unix)]
#[test]
fn saved_pin_is_used_and_a_different_given_pin_stops_before_connecting() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.state()).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(fixture.state(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let pins = fixture.state().join("fingerprints.json");
    fs::write(&pins, format!("{{\"203.0.113.10:22\": \"{FP}\"}}")).unwrap();

    let console = script(true, &["pw"], &[]);
    let calls = Calls::default();
    let mut env1 = test_env(
        &console,
        b"",
        stub(&calls, vec![Err(ErrorCode::ConnectFailed)]),
    );
    assert_eq!(
        code_of(execute(fixture.install(&[]), &mut env1)),
        ErrorCode::ConnectFailed
    );
    assert_eq!(calls.lock().unwrap()[0].fingerprint.as_deref(), Some(FP));
    assert!(console.lock().unwrap().answer_prompts.is_empty());

    let calls = Calls::default();
    let mut env2 = test_env(&console, b"", stub(&calls, vec![Ok(outcome())]));
    let args = fixture.install(&["--fingerprint", OTHER_FP]);
    assert_eq!(
        code_of(execute(args, &mut env2)),
        ErrorCode::HostKeyMismatch
    );
    assert!(calls.lock().unwrap().is_empty());
    // The same key written another way is the same pin.
    let lower = format!("sha256:{}=", &FP[7..]);
    assert_eq!(
        choose_pin(Some(&lower), Some(FP), Lang::En)
            .unwrap()
            .as_deref(),
        Some(FP)
    );

    fs::write(&pins, b"{damaged").unwrap();
    let calls = Calls::default();
    let mut env3 = test_env(&console, b"", stub(&calls, vec![Ok(outcome())]));
    assert_eq!(
        code_of(execute(fixture.install(&[]), &mut env3)),
        ErrorCode::HostKeyRejected
    );
    assert!(calls.lock().unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn success_writes_a_private_result_and_pins_the_accepted_key() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new();
    let console = script(true, &["pw"], &["да"]);
    let calls = Calls::default();
    let mut env = test_env(&console, b"", confirming_stub(&calls, vec![Ok(outcome())]));
    let body = execute(fixture.install(&[]), &mut env).unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["device_id"], DEVICE);
    assert_eq!(body["enrolled"], false);
    assert!(body["next"][0]
        .as_str()
        .unwrap()
        .contains("own-server enroll --dir"));
    assert!(!body.to_string().contains("invitation-planted-secret"));
    let dir = fixture.state().join(DEVICE);
    for name in [
        "bundle.json",
        "outer-ca.pem",
        "inner-ca.pem",
        "device-ca.pem",
    ] {
        assert!(dir.join("bundle").join(name).is_file(), "{name}");
    }
    assert_eq!(
        fs::read(dir.join("invitation")).unwrap(),
        b"invitation-planted-secret"
    );
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir.join("invitation")), 0o600);
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&fixture.state()), 0o700);
    let result = fs::read_to_string(dir.join("result.json")).unwrap();
    assert!(!result.contains("invitation-planted-secret"));
    assert!(result.contains(DEVICE) && result.contains(FP));
    let pins: Value =
        serde_json::from_slice(&fs::read(fixture.state().join("fingerprints.json")).unwrap())
            .unwrap();
    assert_eq!(pins["203.0.113.10:22"], FP);
    assert!(!everything_said(&console).contains("invitation-planted-secret"));
    // A result directory is never reused.
    let calls = Calls::default();
    let mut again = test_env(&console, b"pw\n", stub(&calls, vec![Ok(outcome())]));
    let error = execute(fixture.install(&["--password-stdin"]), &mut again).unwrap_err();
    assert_eq!(
        (error.code, error.detail.as_str()),
        (ErrorCode::Internal, "outdir")
    );
    assert_eq!(calls.lock().unwrap()[0].fingerprint.as_deref(), Some(FP));
}

#[cfg(unix)]
#[test]
fn a_server_device_id_cannot_escape_the_state_directory() {
    let fixture = Fixture::new();
    let console = script(true, &["pw"], &[]);
    let calls = Calls::default();
    let mut evil = outcome();
    evil.device_id = "../escape".into();
    let mut env = test_env(&console, b"", stub(&calls, vec![Ok(evil)]));
    let args = fixture.install(&["--fingerprint", FP]);
    let error = execute(args, &mut env).unwrap_err();
    assert_eq!(
        (error.code, error.detail.as_str()),
        (ErrorCode::Internal, "device-id")
    );
    assert!(!fixture.dir.path().join("escape").exists());
}

#[cfg(unix)]
#[test]
fn commit_applied_keeps_the_accepted_key_and_other_failures_do_not_pin() {
    let fixture = Fixture::new();
    let console = script(true, &["pw"], &["да"]);
    let calls = Calls::default();
    let mut env1 = test_env(
        &console,
        b"",
        confirming_stub(&calls, vec![Err(ErrorCode::AuthFailed)]),
    );
    assert_eq!(
        code_of(execute(fixture.install(&[]), &mut env1)),
        ErrorCode::AuthFailed
    );
    assert!(!fixture.state().join("fingerprints.json").exists());

    let console = script(true, &["pw"], &["да"]);
    let calls = Calls::default();
    let mut env2 = test_env(
        &console,
        b"",
        confirming_stub(&calls, vec![Err(ErrorCode::CommitApplied)]),
    );
    assert_eq!(
        code_of(execute(fixture.install(&[]), &mut env2)),
        ErrorCode::CommitApplied
    );
    let pins = fs::read_to_string(fixture.state().join("fingerprints.json")).unwrap();
    assert!(pins.contains(FP));
    assert!(everything_said(&console).contains("--existing reuse"));
    assert!(!fixture.state().join(DEVICE).exists());
}

#[cfg(unix)]
#[test]
fn encrypted_key_asks_its_passphrase_once_without_echo() {
    let fixture = Fixture::new();
    let key = ssh_keygen(fixture.dir.path(), "id_enc", "pass-planted");
    let key_arg = key.to_string_lossy().into_owned();

    let silent = script(false, &[], &[]);
    let calls = Calls::default();
    let mut env1 = test_env(&silent, b"", stub(&calls, vec![Ok(outcome())]));
    let args = fixture.install(&["--key", &key_arg, "--fingerprint", FP]);
    assert_eq!(code_of(execute(args, &mut env1)), ErrorCode::KeyEncrypted);
    assert!(calls.lock().unwrap().is_empty());

    let console = script(true, &["wrong"], &[]);
    let calls = Calls::default();
    let mut env2 = test_env(&console, b"", stub(&calls, vec![Ok(outcome())]));
    let args = fixture.install(&["--key", &key_arg, "--fingerprint", FP]);
    assert_eq!(code_of(execute(args, &mut env2)), ErrorCode::KeyPassphrase);
    assert_eq!(console.lock().unwrap().secret_prompts.len(), 1);

    let console = script(true, &["pass-planted"], &[]);
    let calls = Calls::default();
    let mut env3 = test_env(
        &console,
        b"",
        stub(&calls, vec![Err(ErrorCode::AuthFailed)]),
    );
    let args = fixture.install(&["--key", &key_arg, "--fingerprint", FP]);
    assert_eq!(code_of(execute(args, &mut env3)), ErrorCode::AuthFailed);
    let calls = calls.lock().unwrap();
    assert!(calls[0].identity && calls[0].password.is_none());
    assert_eq!(calls[0].passphrase.as_deref(), Some("pass-planted"));
    assert!(!everything_said(&console).contains("pass-planted"));
}

#[cfg(unix)]
#[test]
fn key_login_with_sudo_password_retries_by_password_with_the_accepted_key() {
    let fixture = Fixture::new();
    let key = ssh_keygen(fixture.dir.path(), "id_plain", "");
    let key_arg = key.to_string_lossy().into_owned();
    let console = script(true, &["sudo-planted"], &["да"]);
    let calls = Calls::default();
    let installer = confirming_stub(
        &calls,
        vec![
            Err(ErrorCode::SudoPasswordRequired),
            Err(ErrorCode::RemoteFailed),
        ],
    );
    let mut env = test_env(&console, b"", installer);
    let args = fixture.install(&["--key", &key_arg]);
    assert_eq!(code_of(execute(args, &mut env)), ErrorCode::RemoteFailed);
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert!(calls[0].identity && calls[0].password.is_none());
    assert!(!calls[1].identity);
    assert_eq!(calls[1].password.as_deref(), Some("sudo-planted"));
    // The first answer pinned the key: no second question.
    assert_eq!(calls[1].fingerprint.as_deref(), Some(FP));
    assert_eq!(console.lock().unwrap().answer_prompts.len(), 1);
    assert!(!everything_said(&console).contains("sudo-planted"));

    // Without a console the macOS code is returned unchanged.
    let silent = script(false, &[], &[]);
    let calls = Calls::default();
    let mut env2 = test_env(
        &silent,
        b"",
        stub(&calls, vec![Err(ErrorCode::SudoPasswordRequired)]),
    );
    let args = fixture.install(&["--key", &key_arg, "--fingerprint", FP]);
    assert_eq!(
        code_of(execute(args, &mut env2)),
        ErrorCode::SudoPasswordRequired
    );
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[test]
fn credentials_and_requests_are_wiped_and_never_printed() {
    let mut credentials = Credentials {
        password: Some(SecretString::new("pw-planted".into())),
        key_pem: Some(SecretString::new("key-planted".into())),
        passphrase: Some(SecretString::new("phrase-planted".into())),
    };
    let debug = format!("{credentials:?}");
    for planted in ["pw-planted", "key-planted", "phrase-planted"] {
        assert!(!debug.contains(planted));
    }
    credentials.wipe();
    assert!(
        credentials.password.is_none()
            && credentials.key_pem.is_none()
            && credentials.passphrase.is_none()
    );

    let mut secret = SecretString::new("x".repeat(32));
    secret.wipe();
    assert!(secret.expose().is_empty());

    let console = script(false, &[], &[]);
    let shared: SharedConsole = Arc::new(Mutex::new(Box::new(FakeConsole(console))));
    let plan = Plan {
        adopt_legacy_package_state: true,
        device_name: Some("Public device label".into()),
        host: "h".into(),
        port: 22,
        user: "root".into(),
        packages: OfferedPackages::One(vec![1]),
        verify_key: [0; 32],
        product_mode: ProductMode::SocksOnly,
        relay_port: 443,
        enroll_port: 9445,
        advertise: None,
        existing: ExistingIntent::Ask,
        invite_only: false,
        carriers: None,
        lang: Lang::En,
    };
    let draft = Draft {
        host: "h".into(),
        port_text: "22".into(),
        user: "root".into(),
        auth: AuthMode::Password,
        password: SecretString::new("pw-planted".into()),
        key_pem: SecretString::new(String::new()),
        passphrase: SecretString::new(String::new()),
    };
    let mut parsed = parse_draft(draft, Lang::En).unwrap();
    let accepted = Arc::new(Mutex::new(None));
    let mut request = build_request(&plan, &mut parsed, None, &shared, &accepted);
    assert!(request.adopt_legacy_package_state);
    assert_eq!(request.device_name.as_deref(), Some("Public device label"));
    assert!(parsed.password.is_none(), "the request takes the only copy");
    assert!(format!("{request:?}").contains("redacted"));
    assert!(!format!("{request:?}").contains("pw-planted"));
    // Without a console nobody can choose: the library returns
    // existing_choice_required instead of a silent default.
    assert!(request.choose_existing.is_none());
    wipe_request(&mut request);
    assert!(
        request.password.is_none()
            && request.identity_pem.is_none()
            && request.passphrase.is_none()
    );
}

#[test]
fn error_codes_and_texts_are_the_macos_ones() {
    assert_eq!(EXIT_PROVISION, 2);
    for code in [
        ErrorCode::AuthMissing,
        ErrorCode::AuthAmbiguous,
        ErrorCode::KeyInvalid,
        ErrorCode::KeyEncrypted,
        ErrorCode::KeyPassphrase,
        ErrorCode::HostKeyMismatch,
        ErrorCode::HostKeyUnconfirmed,
        ErrorCode::HostKeyRejected,
        ErrorCode::SudoPasswordRequired,
        ErrorCode::PackageInvalid,
        ErrorCode::PackageSignature,
        ErrorCode::PasswordInvalid,
        ErrorCode::EnrollFailed,
        ErrorCode::CommitApplied,
        ErrorCode::Internal,
    ] {
        for lang in [Lang::Ru, Lang::En] {
            let error = failed(code, "", lang);
            let body = failure_body(&error);
            assert_eq!(body["ok"], false);
            assert_eq!(body["code"], code.as_str());
            assert_eq!(ErrorCode::parse(body["code"].as_str().unwrap()), Some(code));
            assert_eq!(
                body["text"],
                ProvisionError::new(code, "", lang).to_string()
            );
        }
    }
    assert_eq!(
        failed(ErrorCode::HostKeyMismatch, "", Lang::Ru).to_string(),
        "Отпечаток ключа сервера не совпадает с сохранённым. Подключение остановлено."
    );
    let fixture = Fixture::new();
    let console = script(false, &[], &[]);
    let calls = Calls::default();
    let mut env = test_env(&console, b"", stub(&calls, vec![]));
    assert_eq!(
        code_of(execute(fixture.install(&["--lang", "de"]), &mut env)),
        ErrorCode::Internal
    );
    assert_eq!(
        code_of(execute(fixture.install(&["--existing", "maybe"]), &mut env)),
        ErrorCode::Internal
    );
    assert_eq!(
        code_of(execute(fixture.install(&["--advertise", "x"]), &mut env)),
        ErrorCode::BadPort
    );
}

#[test]
fn existing_install_choice_and_progress_follow_the_macos_window() {
    for (answer, choice) in [
        ("1", Choice::Update),
        ("обновить", Choice::Update),
        ("2", Choice::Reuse),
        ("3", Choice::Cancel),
        ("", Choice::Cancel),
    ] {
        let console = script(true, &[], &[answer]);
        let shared: SharedConsole = Arc::new(Mutex::new(Box::new(FakeConsole(console))));
        assert_eq!(choose_existing(&shared, Lang::Ru), choice, "{answer}");
    }
    let silent: SharedConsole = Arc::new(Mutex::new(Box::new(FakeConsole(script(
        false,
        &[],
        &["1"],
    )))));
    assert_eq!(choose_existing(&silent, Lang::Ru), Choice::Cancel);
    assert_eq!(
        progress_line(Stage::Connecting, Lang::Ru),
        "[1/5] Подключаемся"
    );
    assert_eq!(
        progress_line(Stage::Enrolling, Lang::En),
        "[5/5] Connecting this device"
    );

    let fixture = Fixture::new();
    let console = script(false, &[], &[]);
    let calls = Calls::default();
    let mut env = test_env(
        &console,
        b"pw\n",
        stub(&calls, vec![Err(ErrorCode::ExistingChoiceRequired)]),
    );
    let args = fixture.install(&[
        "--password-stdin",
        "--fingerprint",
        FP,
        "--existing",
        "reuse",
    ]);
    assert_eq!(
        code_of(execute(args, &mut env)),
        ErrorCode::ExistingChoiceRequired
    );
    let calls = calls.lock().unwrap();
    assert_eq!(calls[0].existing, Some(ExistingIntent::Reuse));
    assert!(calls[0].invite_only && !calls[0].choose);
    assert_eq!(calls[0].password.as_deref(), Some("pw"));
}

#[test]
fn windows_online_profile_turns_on_the_system_tunnel() {
    let mut settings = aegis_core::Settings {
        mode: aegis_core::Mode::Relay,
        ..Default::default()
    };
    settings.ingress.allow_fallback = true;
    let rendered = toml::to_string_pretty(&settings).unwrap();
    let converted = windows_online_profile(rendered.as_bytes(), Lang::En).unwrap();
    let back: aegis_core::Settings =
        toml::from_str(std::str::from_utf8(&converted).unwrap()).unwrap();
    let tunnel = back.windows_tunnel.expect("system tunnel");
    assert!(tunnel.kill_switch && tunnel.include_routes.is_empty());
    assert_eq!(back.ingress.primary, aegis_core::IngressPrimary::Socks5);
    assert!(!back.ingress.allow_fallback && !back.ingress.wide.enabled);
    let direct = toml::to_string_pretty(&aegis_core::Settings::default()).unwrap();
    assert_eq!(
        windows_online_profile(direct.as_bytes(), Lang::En)
            .unwrap_err()
            .code,
        ErrorCode::EnrollFailed
    );
}

#[cfg(unix)]
fn fake_client(dir: &Path, fail_redeem: bool) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("fake-aegis-client");
    let log = dir.join("client.log");
    let redeem = if fail_redeem { "exit 7" } else { "true" };
    let body = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{log}'\ncase \"$2\" in\n  redeem) {redeem} ;;\n  bundle-render)\n    out=''\n    while [ $# -gt 0 ]; do [ \"$1\" = --output ] && out=\"$2\"; shift; done\n    printf 'mode = \"relay\"\\n' > \"$out\" ;;\nesac\n",
        log = log.display()
    );
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[cfg(unix)]
#[test]
fn enrollment_runs_the_client_sequence_and_shreds_the_invitation() {
    let fixture = Fixture::new();
    let console = script(true, &["pw"], &["да"]);
    let calls = Calls::default();
    let client = fake_client(fixture.dir.path(), false);
    let mut env = test_env(&console, b"", confirming_stub(&calls, vec![Ok(outcome())]));
    let mut argv = fixture.install(&["--client", &client.to_string_lossy()]);
    if let OwnServerCommand::Install(install) = &mut argv.command {
        install.no_enroll = false;
    }
    let body = execute(argv, &mut env).unwrap();
    assert_eq!(body["enrolled"], true, "{body}");
    let dir = fixture.state().join(DEVICE);
    let log = fs::read_to_string(fixture.dir.path().join("client.log")).unwrap();
    let verbs: Vec<&str> = log
        .lines()
        .map(|line| line.split(' ').nth(1).unwrap())
        .collect();
    assert_eq!(
        verbs,
        ["prepare", "bundle-inspect", "redeem", "bundle-render"]
    );
    assert!(log.contains(&format!("--device-id {DEVICE}")));
    assert!(log.contains("--invitation-file"));
    assert!(!log.contains("invitation-planted-secret"));
    assert!(!dir.join("invitation").exists());
    assert!(dir.join("config/client.toml").is_file());
    assert!(dir.join("config/ca.pem").is_file() && dir.join("config/inner-ca.pem").is_file());
    assert!(dir.join("identity").is_dir());
    assert_eq!(body["config"], json!(dir.join("config/client.toml")));
}

#[cfg(unix)]
#[test]
fn a_failed_redeem_keeps_the_invitation_for_enroll() {
    let fixture = Fixture::new();
    let console = script(true, &["pw"], &["да"]);
    let calls = Calls::default();
    let client = fake_client(fixture.dir.path(), true);
    let mut env = test_env(&console, b"", confirming_stub(&calls, vec![Ok(outcome())]));
    let mut argv = fixture.install(&["--client", &client.to_string_lossy()]);
    if let OwnServerCommand::Install(install) = &mut argv.command {
        install.no_enroll = false;
    }
    let error = execute(argv, &mut env).unwrap_err();
    assert_eq!(
        (error.code, error.detail.as_str()),
        (ErrorCode::EnrollFailed, "redeem")
    );
    let dir = fixture.state().join(DEVICE);
    assert_eq!(
        fs::read(dir.join("invitation")).unwrap(),
        b"invitation-planted-secret"
    );
    // `own-server enroll` resumes from the saved result once redeem works.
    fs::create_dir(fixture.dir.path().join("ok")).unwrap();
    let ok_client = fake_client(&fixture.dir.path().join("ok"), false);
    let mut env2 = env_with_dir(&console);
    let args = parse(&[
        "enroll",
        "--dir",
        &dir.to_string_lossy(),
        "--client",
        &ok_client.to_string_lossy(),
    ]);
    // The identity directory from the failed attempt is reused by `prepare`.
    let body = execute(args, &mut env2).unwrap();
    assert_eq!(body["enrolled"], true);
    assert!(!dir.join("invitation").exists());
}

#[cfg(unix)]
fn env_with_dir(console: &Arc<Mutex<Script>>) -> Env {
    let calls = Calls::default();
    test_env(console, b"", stub(&calls, vec![]))
}

/// `--carriers tcp-only` reaches the library as the explicit choice; without
/// the flag the library decides; anything else is refused before connecting.
#[test]
fn carriers_flag_is_the_explicit_offer_and_absent_leaves_it_to_the_library() {
    let fixture = Fixture::new();
    for (extra, expected) in [
        (&["--carriers", "tcp-only"][..], Some(Carriers::TcpOnly)),
        (&["--carriers", "quic"][..], Some(Carriers::Quic)),
        (&[][..], None),
    ] {
        let console = script(false, &[], &[]);
        let calls = Calls::default();
        let mut env = test_env(&console, b"pw\n", stub(&calls, vec![Ok(outcome())]));
        let mut argv = vec!["--password-stdin", "--fingerprint", FP];
        argv.extend_from_slice(extra);
        let body = execute(fixture.install(&argv), &mut env).unwrap();
        assert_eq!(body["carriers"], "tcp-only");
        assert_eq!(body["macos_packet"], false);
        assert_eq!(calls.lock().unwrap()[0].carriers, expected, "{extra:?}");
        fs::remove_dir_all(fixture.state()).unwrap();
    }
    let console = script(false, &[], &[]);
    let calls = Calls::default();
    let mut env = test_env(&console, b"pw\n", stub(&calls, vec![Ok(outcome())]));
    let args = fixture.install(&["--password-stdin", "--fingerprint", FP, "--carriers", "udp"]);
    let error = execute(args, &mut env).unwrap_err();
    assert_eq!(
        (error.code, error.detail.as_str()),
        (ErrorCode::Internal, "carriers")
    );
    assert!(calls.lock().unwrap().is_empty());
}
