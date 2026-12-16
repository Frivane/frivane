//! An invitation the server refused (expired, used or unknown) is its own
//! exit status: the window runs `own-server enroll` elevated and sees no
//! stderr, so before this it could only say "exit code 2".
use super::*;

#[cfg(unix)]
const DEVICE: &str = "own-0011223344556677";

/// What `aegis-client device redeem` prints when the authority answers
/// `rejected`, plain and as a private-log line.
const REFUSALS: [&str; 2] = [
    "Error: the enrollment authority rejected this request; the local request is retained. \
     Check that the invitation is unused and was issued for this device, then run the same \
     command again",
    r#"{"diagnostics":"private","error_kind":"enrollment_rejected","event_code":"client_failed","level":"ERROR"}"#,
];

#[test]
fn the_authority_refusal_is_recognised_in_both_forms() {
    for text in REFUSALS {
        assert!(invitation_refused(text.as_bytes()), "{text}");
    }
    for text in [
        "Error: enrollment requires authority recovery; the local request is retained",
        "Error: connection refused; rerun to resume",
        "",
    ] {
        assert!(!invitation_refused(text.as_bytes()), "{text}");
    }
}

#[test]
fn only_the_refused_invitation_changes_the_exit_status() {
    let lang = Lang::En;
    assert_eq!(
        exit_status(&failed(ErrorCode::EnrollFailed, INVITATION_REFUSED, lang)),
        EXIT_INVITATION_REFUSED
    );
    assert_eq!(EXIT_INVITATION_REFUSED, 3);
    for (code, detail) in [
        (ErrorCode::EnrollFailed, "redeem"),
        (ErrorCode::EnrollFailed, "invitation"),
        (ErrorCode::Internal, INVITATION_REFUSED),
    ] {
        assert_eq!(
            exit_status(&failed(code, detail, lang)),
            EXIT_PROVISION,
            "{detail}"
        );
    }
}

#[cfg(unix)]
fn client_refusing(dir: &Path, stderr: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("refusing-aegis-client");
    let log = dir.join("client.log");
    let body = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$2\" >> '{log}'\ncase \"$2\" in\n  redeem) printf '%s\\n' '{stderr}' >&2; exit 1 ;;\nesac\n",
        log = log.display(),
    );
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[cfg(unix)]
#[test]
fn a_refused_redeem_is_reported_once_and_keeps_the_invitation() {
    for stderr in REFUSALS {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::write(state.join("invitation"), b"invitation-planted-secret").unwrap();
        let client = client_refusing(dir.path(), stderr);
        let mut env = Env {
            console: Arc::new(Mutex::new(console::terminal())),
            stdin: Box::new(io::Cursor::new(Vec::new())),
            installer: Box::new(network_install),
            exe_dir: None,
            elevated: false,
        };
        let error = enroll_device(&client, &state, DEVICE, "full-wide-tun", &mut env, Lang::En)
            .err()
            .expect("a refused invitation enrolled");
        assert_eq!(
            (error.code, error.detail.as_str()),
            (ErrorCode::EnrollFailed, INVITATION_REFUSED)
        );
        assert_eq!(exit_status(&error), EXIT_INVITATION_REFUSED);
        let log = fs::read_to_string(dir.path().join("client.log")).unwrap();
        // Not resumable: one redeem, and nothing after it.
        assert_eq!(log.lines().filter(|verb| *verb == "redeem").count(), 1);
        assert_eq!(log.lines().last(), Some("redeem"));
        assert_eq!(
            fs::read(state.join("invitation")).unwrap(),
            b"invitation-planted-secret"
        );
    }
}
