//! What sudo-rs (the default `sudo` of Ubuntu 26.04) and classic sudo say.
//! The sudo-rs texts are the exact output of sudo-rs 0.2.13-0ubuntu1.2.

use super::*;

const RS_FORBIDDEN: &[u8] = b"sudo: I'm sorry nosudo. I'm afraid I can't do that\n";
const RS_WRONG: &[u8] = b"\nsudo: Authentication failed, try again.\n\nsudo: Authentication required but not attempted\n";
const RS_THREE: &[u8] = b"\nsudo: Authentication failed, try again.\n\nsudo: Authentication failed, try again.\n\nsudo: maximum 3 incorrect authentication attempts\n";
const RS_EMPTY: &[u8] = b"\nsudo: Authentication required but not attempted\n";

fn probe(stderr: &[u8]) -> ProvisionError {
    sudo_probe_status(1, stderr, "s3cret-value", Lang::En).unwrap_err()
}

#[test]
fn a_user_sudo_rs_forbids_is_not_a_wrong_password() {
    let error = probe(RS_FORBIDDEN);
    assert_eq!(error.code, ErrorCode::SudoRequired);
    assert_eq!(
        probe(b"nosudo is not in the sudoers file.\n").code,
        ErrorCode::SudoRequired
    );
}

#[test]
fn a_wrong_password_is_named_for_both_sudos() {
    for stderr in [
        RS_WRONG,
        RS_THREE,
        RS_EMPTY,
        b"Sorry, try again.\nsudo: 1 incorrect password attempt\n",
        b"\nsudo: no password was provided\n",
    ] {
        let error = probe(stderr);
        assert_eq!(error.code, ErrorCode::SudoFailed);
        assert_eq!(error.detail, "");
        assert!(!error.to_string().contains("s3cret-value"));
    }
    // Anything else is not read as either.
    let other = probe(b"sudo: unable to resolve host\n");
    assert_eq!(other.code, ErrorCode::SudoFailed);
    assert_eq!(other.detail, "sudo probe failed");
}

#[test]
fn a_privileged_command_sudo_rs_refuses_keeps_its_reason() {
    let reply = |stderr: &[u8], needs_password| {
        let error = parse_reply(1, b"", stderr, needs_password, None, Lang::En).unwrap_err();
        commit_outcome_unknown(error, Lang::En).code
    };
    assert_eq!(reply(RS_FORBIDDEN, true), ErrorCode::SudoRequired);
    for stderr in [RS_WRONG, RS_THREE, RS_EMPTY] {
        assert_eq!(reply(stderr, true), ErrorCode::SudoFailed);
        // Without a password nothing here is read as a password failure.
        assert_eq!(reply(stderr, false), ErrorCode::RemoteFailed);
    }
    // Classic sudo: the probe was allowed, this command is not.
    let classic =
        b"Sorry, user admin is not allowed to execute '/usr/bin/python3' as root on host.\n";
    assert_eq!(reply(classic, true), ErrorCode::SudoRequired);
    // The installer's own refusal still wins over anything sudo printed.
    let both = b"sudo: Authentication failed, try again.\n{\"error\":\"disk_full\"}\n";
    assert_eq!(reply(both, true), ErrorCode::DiskFull);
}
