use crate::error::{ErrorCode, ProvisionError};
use crate::sudo_reply::{self, SudoRefusal};
use crate::text::Lang;

#[cfg(test)]
#[path = "remote_reply_tests.rs"]
mod remote_reply_tests;

#[cfg(test)]
#[path = "remote_reply_window_tests.rs"]
mod remote_reply_window_tests;

#[cfg(test)]
#[path = "remote_reply_profile_tests.rs"]
mod remote_reply_profile_tests;

// Default local marker for a completed server refusal. Never reuse arbitrary
// remote detail: it may be empty, "timeout", or a credential. UpdateProfileChanged
// additionally admits only three exact tags, reconstructed from local literals.
const SERVER_REFUSED: &str = "server refused the installer request";
const FINISHED_FAILURE: &str = "remote command failed";

/// Progress steps the installer prints only once `commit` may have changed
/// the server. It prints `apply` right before commit's first write or
/// systemctl; the others are later stages. Before `apply` a finished failure
/// changed nothing, so the retry advice of an exact error holds. After it,
/// only a completed result says what happened. The installer QA compares
/// this set with the installer's own progress calls.
const COMMIT_CHANGES: &[&str] = &["apply", "firewall", "services", "invite"];

pub(super) fn parse_reply(
    status: u32,
    stdout: &[u8],
    stderr: &[u8],
    needs_password: bool,
    password: Option<&str>,
    lang: Lang,
) -> Result<serde_json::Value, ProvisionError> {
    if status != 0 {
        let error = parse_remote(stderr, password, lang);
        if completed_refusal(&error) {
            return Err(error);
        }
        // The installer's usage refusal is emitted on stdout, not stderr.
        let stdout_error = parse_remote(stdout, password, lang);
        if completed_refusal(&stdout_error) {
            return Err(stdout_error);
        }
        if error.detail.is_empty() {
            return Err(error);
        }
        if stdout_error.detail.is_empty() {
            return Err(stdout_error);
        }
        let code = match sudo_reply::command_refusal(stderr).filter(|_| needs_password) {
            Some(SudoRefusal::Forbidden) => ErrorCode::SudoRequired,
            Some(SudoRefusal::Password) => ErrorCode::SudoFailed,
            None => return Err(error),
        };
        return Err(ProvisionError::new(code, "", lang));
    }
    parse_success(stdout, stderr, lang)
}

/// Exit 0 owes one complete result object on stdout.
fn parse_success(
    stdout: &[u8],
    stderr: &[u8],
    lang: Lang,
) -> Result<serde_json::Value, ProvisionError> {
    // A complete but invalid reply is a protocol failure. After the change
    // marker the commit may stand while its reply is unusable: unknown.
    let invalid = if scan(&String::from_utf8_lossy(stderr)).changes {
        ""
    } else {
        FINISHED_FAILURE
    };
    let failed = |detail| Err(ProvisionError::new(ErrorCode::RemoteFailed, detail, lang));
    let value = match serde_json::from_slice::<serde_json::Value>(stdout) {
        Ok(value) => value,
        // EOF (including no stdout) is an incomplete response.
        Err(error) if error.is_eof() => return failed(""),
        Err(_) => return failed(invalid),
    };
    if let Some(error) = refusal(&value, lang) {
        return Err(error);
    }
    let Some(map) = value.as_object() else {
        return failed(invalid);
    };
    if map.contains_key("error") {
        return failed(invalid);
    }
    if let Some(step) = map.get("progress") {
        // A lone progress line is an unfinished reply. Any other use of the
        // field is not a result this client knows.
        return failed(if map.len() == 1 && step.is_string() {
            ""
        } else {
            invalid
        });
    }
    Ok(value)
}

/// A commit that hit the client's limit, whose connection ended without a
/// result, or that ended without one after the installer's change marker,
/// may still be running or half applied on the server. Say so, instead of
/// "the installer stopped": a retry meanwhile gets `busy`, and a later retry
/// rolls the unfinished run back first.
///
/// Progress lines are not a result. A reset connection leaves
/// `{"progress":"firewall"}{"progress":"services"}` on stderr, and that used
/// to be reported as a finished failure while the server was still in commit.
pub(super) fn commit_outcome_unknown(error: ProvisionError, lang: Lang) -> ProvisionError {
    if error.code == ErrorCode::RemoteFailed && commit_reply_absent(&error.detail) {
        ProvisionError::new(ErrorCode::CommitTimeout, "", lang)
    } else {
        error
    }
}

fn commit_reply_absent(detail: &str) -> bool {
    // Session::exec uses these fixed markers after command submission may have
    // started. "channel" is deliberately absent: opening the session failed
    // before submission. No transport stderr is ever copied into this field.
    if matches!(
        detail.trim(),
        "" | "timeout" | "disconnect" | "exec" | "stdin" | "eof" | "stdout"
    ) {
        return true;
    }
    let mut rest = detail;
    let mut saw_progress = false;
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return saw_progress;
        }
        if !rest.starts_with('{') {
            return false;
        }
        let Some(end) = rest.find('}') else {
            return false;
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&rest[..=end]) else {
            return false;
        };
        let Some(map) = value.as_object() else {
            return false;
        };
        if map.len() != 1 || map.get("progress").and_then(|item| item.as_str()).is_none() {
            return false;
        }
        saw_progress = true;
        rest = &rest[end + 1..];
    }
}

pub(super) fn parse_remote(stderr: &[u8], _password: Option<&str>, lang: Lang) -> ProvisionError {
    let text = String::from_utf8_lossy(stderr);
    for line in text.lines().rev() {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(line) {
            if let Some(error) = refusal(&value, lang) {
                return error;
            }
        }
    }
    // Called on a completed process: empty/plain diagnostics are failures, not
    // disconnections. Only protocol evidence below can make this uncertain.
    let detail = if reply_uncertain(&text) {
        ""
    } else {
        FINISHED_FAILURE
    };
    ProvisionError::new(ErrorCode::RemoteFailed, detail, lang)
}

fn reply_uncertain(text: &str) -> bool {
    let scan = scan(text);
    scan.truncated || scan.changes || (scan.progress && !scan.other)
}

/// What a finished process left on one stream. Never keeps the text itself.
#[derive(Default)]
struct Scan {
    /// An object-shaped reply ends at JSON EOF.
    truncated: bool,
    /// At least one complete `{"progress":"<step>"}`.
    progress: bool,
    /// Anything else: plain text, other JSON, invalid UTF-8.
    other: bool,
    /// A step from `COMMIT_CHANGES`: commit may have changed the server.
    changes: bool,
}

fn scan(text: &str) -> Scan {
    let mut scan = Scan::default();
    for line in text.lines() {
        let line = line.trim();
        let mut stream = serde_json::Deserializer::from_str(line).into_iter::<serde_json::Value>();
        loop {
            let rest = line[stream.byte_offset()..].trim_start();
            if rest.is_empty() {
                break;
            }
            if !rest.starts_with('{') {
                scan.other = true;
                break;
            }
            match stream.next() {
                Some(Ok(value)) => match progress_step(&value) {
                    Some(step) => {
                        scan.progress = true;
                        scan.changes |= COMMIT_CHANGES.contains(&step);
                    }
                    None => scan.other = true,
                },
                Some(Err(error)) => {
                    if error.is_eof() {
                        scan.truncated = true;
                    } else {
                        scan.other = true;
                    }
                    break;
                }
                None => break,
            }
        }
    }
    scan
}

fn progress_step(value: &serde_json::Value) -> Option<&str> {
    value
        .as_object()
        .filter(|map| map.len() == 1)
        .and_then(|map| map.get("progress"))
        .and_then(|item| item.as_str())
}

fn completed_refusal(error: &ProvisionError) -> bool {
    error.detail == SERVER_REFUSED
        || (error.code == ErrorCode::UpdateProfileChanged
            && crate::text::update_profile_advice::marker(Some(error.detail.as_str())).is_some())
}

fn refusal(value: &serde_json::Value, lang: Lang) -> Option<ProvisionError> {
    let code = value.get("error")?.as_str()?;
    let mapped = ErrorCode::parse(code).unwrap_or(ErrorCode::RemoteFailed);
    if mapped == ErrorCode::UpdateProfileChanged {
        if let Some(detail) = crate::text::update_profile_advice::marker(
            value.get("detail").and_then(serde_json::Value::as_str),
        ) {
            return Some(ProvisionError::new(mapped, detail, lang));
        }
    }
    Some(ProvisionError::new(mapped, SERVER_REFUSED, lang))
}
