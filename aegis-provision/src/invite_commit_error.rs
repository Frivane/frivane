//! Second-commit refusal. The server is already installed; the receipt must
//! name the installer's code and a fixed detail, never an arbitrary remote line.
use crate::error::{ErrorCode, ProvisionError};

const ROWS: &[(&str, &str)] = &[
    (
        "busy",
        "another install, update or removal is still running on this server",
    ),
    ("busy", "aegis-own-leaf-renewal.service still running"),
    ("invite", "device registry transaction busy"),
    (
        "invite",
        "registry rollback or same-generation equivocation rejected",
    ),
    (
        "invite",
        "hash-only registration failed; matching server required",
    ),
    ("not_installed", "reuse"),
    ("authority_not_ready", ""),
    ("authority_not_ready", "lab"),
];

const CODES: &[&str] = &[
    "busy",
    "invite",
    "not_installed",
    "authority_not_ready",
    "command_failed",
    "service_not_active",
];

pub(super) fn manual_invitation(
    decision: &str,
    device_id: &str,
    stderr: &[u8],
    fallback: &ProvisionError,
) -> ProvisionError {
    let (code, detail) = installer_cause(stderr)
        .unwrap_or_else(|| (fallback.code.as_str(), local_marker(&fallback.detail)));
    ProvisionError::new(
        ErrorCode::CommitApplied,
        format_detail(decision, device_id, code, detail),
        fallback.lang,
    )
}

fn installer_cause(stderr: &[u8]) -> Option<(&'static str, &'static str)> {
    let text = String::from_utf8_lossy(stderr);
    let mut found = None;
    for line in text.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
            continue;
        };
        let Some(code) = value.get("error").and_then(|item| item.as_str()) else {
            continue;
        };
        let detail = value
            .get("detail")
            .and_then(|item| item.as_str())
            .unwrap_or("");
        if let Some(pair) = allow(code, detail) {
            found = Some(pair);
        }
    }
    found
}

fn allow(code: &str, detail: &str) -> Option<(&'static str, &'static str)> {
    if let Some(row) = ROWS.iter().find(|row| row.0 == code && row.1 == detail) {
        return Some(*row);
    }
    CODES
        .iter()
        .find(|item| **item == code)
        .map(|code| (*code, ""))
}

fn local_marker(detail: &str) -> &'static str {
    match detail.trim() {
        "timeout" => "timeout",
        "disconnect" => "disconnect",
        "exec" => "exec",
        "stdin" => "stdin",
        "eof" => "eof",
        "stdout" => "stdout",
        _ => "",
    }
}

fn format_detail(decision: &str, device_id: &str, code: &str, detail: &str) -> String {
    let mut text = format!("invite_manual:{decision}:{device_id}");
    if !code.is_empty() {
        text.push_str(" [");
        text.push_str(code);
        text.push(']');
        if !detail.is_empty() {
            text.push(' ');
            text.push_str(detail);
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Lang;

    fn fallback(detail: &str) -> ProvisionError {
        ProvisionError::new(ErrorCode::RemoteFailed, detail, Lang::En)
    }

    #[test]
    fn busy_registry_marker_is_kept_and_a_foreign_detail_is_not() {
        let stderr = b"{\"progress\":\"invite\"}\n{\"detail\":\"device registry transaction busy\",\"error\":\"invite\"}\n";
        let error = manual_invitation(
            "install",
            "hello-qa",
            stderr,
            &fallback("server refused the installer request"),
        );
        assert_eq!(error.code, ErrorCode::CommitApplied);
        assert_eq!(
            error.detail,
            "invite_manual:install:hello-qa [invite] device registry transaction busy"
        );
        let secret = b"{\"error\":\"invite\",\"detail\":\"token hunter2secret\"}\n";
        let hidden = manual_invitation("install", "hello-qa", secret, &fallback(""));
        assert!(hidden.detail.contains("[invite]"));
        assert!(!hidden.detail.contains("hunter2secret"));
        assert!(!hidden.detail.contains("token"));
    }

    #[test]
    fn leaf_lock_and_generation_conflict_stay_distinct() {
        let leaf =
            b"{\"error\":\"busy\",\"detail\":\"aegis-own-leaf-renewal.service still running\"}\n";
        let error = manual_invitation("install", "hello-qa", leaf, &fallback(""));
        assert!(error
            .detail
            .contains("[busy] aegis-own-leaf-renewal.service still running"));
        let generation = b"{\"error\":\"invite\",\"detail\":\"registry rollback or same-generation equivocation rejected\"}\n";
        let error = manual_invitation("reuse", "hello-qa", generation, &fallback(""));
        assert!(error
            .detail
            .contains("[invite] registry rollback or same-generation equivocation rejected"));
    }

    #[test]
    fn transport_timeout_names_the_local_marker_only() {
        let error = manual_invitation("install", "hello-qa", b"", &fallback("timeout"));
        assert_eq!(
            error.detail,
            "invite_manual:install:hello-qa [remote_failed] timeout"
        );
        let dropped = manual_invitation(
            "install",
            "hello-qa",
            b"not json hunter2secret",
            &fallback("server refused the installer request"),
        );
        assert_eq!(
            dropped.detail,
            "invite_manual:install:hello-qa [remote_failed]"
        );
        assert!(!dropped.detail.contains("hunter2secret"));
    }

    #[test]
    fn second_commit_uses_the_receipt_helper() {
        let source = include_str!("install.rs");
        assert_eq!(source.matches(".map_err(|_| manual())").count(), 1);
        assert!(source.contains("manual_invitation("));
    }

    #[test]
    fn the_leaf_timer_starts_only_after_the_invitation_commit() {
        let install = include_str!("install.rs");
        let life = include_str!("install_lifecycle.rs");
        let probe = install.find("enable_leaf_before_invite(").expect("enable");
        let commit = install.find("run_remote_stderr(").expect("invite");
        let start = install.find("start_leaf_after_invite(").expect("start");
        assert!(probe < commit && commit < start);
        assert!(life.contains("defer_start: defer_leaf"));
        assert!(life.contains("defer_start: false"));
        assert!(life.contains("None, true"));
        assert!(life.contains("LeafStart::Immediate"));
    }
}
