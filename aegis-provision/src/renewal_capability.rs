//! Whether the installed server binary can enable the leaf timer without
//! starting it. `--help` is read only: clap exits before the subcommand body,
//! so the probe does not take the install lock or start a timer.
use crate::error::{ErrorCode, ProvisionError};
use crate::text::Lang;

pub(super) const FLAG: &str = "--defer-start";

/// Installer detail when `enable --now` of the registry timer fails after the
/// hash is already stored. The invitation is not cancelled.
pub(super) const REGISTRY_TIMER_DETAIL: &str =
    "device policy expires in one hour without the registry refresh timer";

pub(super) const REGISTRY_TIMER_WARNING: &str =
    "invitation registered; device policy expires in one hour without the registry refresh timer";

pub(super) const RENEWAL_REFUSED: &str =
    "[remote_failed] certificate renewal on the installed binary was refused; choose update";

pub(super) const LEAF_AFTER_INVITE: &str =
    "invitation registered; certificate renewal on the installed binary was refused; choose update";

const HELP_LIMIT: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LeafStart {
    /// This binary accepts `--defer-start`: enable now, start after the hash.
    Deferred,
    /// Older binary: its only call starts the timer. Run that call after the hash.
    Immediate,
}

pub(super) fn renewal_refused(lang: Lang) -> ProvisionError {
    ProvisionError::new(ErrorCode::CommitApplied, RENEWAL_REFUSED, lang)
}

pub(super) fn help_transport_refusal(detail: &str) -> &'static str {
    match detail {
        "timeout" => "[timeout] certificate renewal help was refused; choose update",
        "disconnect" => "[disconnect] certificate renewal help was refused; choose update",
        "exec" => "[exec] certificate renewal help was refused; choose update",
        "channel" => "[channel] certificate renewal help was refused; choose update",
        "stdin" => "[stdin] certificate renewal help was refused; choose update",
        "eof" => "[eof] certificate renewal help was refused; choose update",
        "stdout" => "[stdout] certificate renewal help was refused; choose update",
        _ => RENEWAL_REFUSED,
    }
}

/// Successful help for this subcommand decides the plan. Any other result
/// refuses: a missing flag is not inferred from an error or from the JSON
/// acknowledgement of a command that actually ran.
pub(super) fn classify_renewal_help(status: u32, stdout: &[u8]) -> Result<LeafStart, ()> {
    if status != 0 || stdout.is_empty() || stdout.len() > HELP_LIMIT {
        return Err(());
    }
    let text = std::str::from_utf8(stdout).map_err(|_| ())?;
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.starts_with('{') || !help_page(trimmed) {
        return Err(());
    }
    if lists_flag(trimmed, FLAG) {
        Ok(LeafStart::Deferred)
    } else {
        Ok(LeafStart::Immediate)
    }
}

pub(super) fn registry_timer_off(stderr: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(stderr) else {
        return false;
    };
    text.lines().any(|line| {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
            return false;
        };
        value.get("error").and_then(|item| item.as_str()) == Some("command_failed")
            && value.get("detail").and_then(|item| item.as_str()) == Some(REGISTRY_TIMER_DETAIL)
    })
}

fn help_page(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim();
        (line.starts_with("Usage:") || line.starts_with("USAGE:"))
            && line.contains("configure-certificate-renewal")
    })
}

fn lists_flag(text: &str, flag: &str) -> bool {
    text.lines().any(|line| flag_on_line(line, flag))
}

fn flag_on_line(line: &str, flag: &str) -> bool {
    let bytes = line.as_bytes();
    let mut start = 0;
    while let Some(offset) = line[start..].find(flag) {
        let index = start + offset;
        let end = index + flag.len();
        let before = index == 0 || !bytes[index - 1].is_ascii_alphanumeric();
        let after = bytes
            .get(end)
            .is_none_or(|byte| !byte.is_ascii_alphanumeric() && *byte != b'-');
        if before && after {
            return true;
        }
        start = end;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD_HELP: &str = "\
Install/enable the bounded Rust renewal job for the common-cert layout\n\
\n\
Usage: aegis-server own-server configure-certificate-renewal\n\
\n\
Options:\n\
  -h, --help  Print help\n";

    const NEW_HELP: &str = "\
Install/enable the bounded Rust renewal job for the common-cert layout\n\
\n\
Usage: aegis-server own-server configure-certificate-renewal [OPTIONS]\n\
\n\
Options:\n\
      --defer-start\n\
          Enable the timer without starting it\n\
\n\
  -h, --help\n\
          Print help\n";

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Step {
        Help,
        EnableWithoutStart,
        RecordInvitation,
        StartLeaf,
    }

    fn reuse_order(plan: LeafStart) -> &'static [Step] {
        match plan {
            LeafStart::Deferred => &[
                Step::Help,
                Step::EnableWithoutStart,
                Step::RecordInvitation,
                Step::StartLeaf,
            ],
            LeafStart::Immediate => &[Step::Help, Step::RecordInvitation, Step::StartLeaf],
        }
    }

    fn invitation_precedes_leaf_start(steps: &[Step]) -> bool {
        let invite = steps
            .iter()
            .position(|step| *step == Step::RecordInvitation);
        let start = steps.iter().position(|step| *step == Step::StartLeaf);
        matches!((invite, start), (Some(invite), Some(start)) if invite < start)
    }

    #[test]
    fn old_help_records_the_invitation_before_the_leaf_starts() {
        let plan = classify_renewal_help(0, OLD_HELP.as_bytes()).unwrap();
        assert_eq!(plan, LeafStart::Immediate);
        let steps = reuse_order(plan);
        assert!(invitation_precedes_leaf_start(steps));
        assert!(!steps.contains(&Step::EnableWithoutStart));
    }

    #[test]
    fn new_help_enables_without_starting_and_still_records_first() {
        let plan = classify_renewal_help(0, NEW_HELP.as_bytes()).unwrap();
        assert_eq!(plan, LeafStart::Deferred);
        let steps = reuse_order(plan);
        let enable = steps
            .iter()
            .position(|step| *step == Step::EnableWithoutStart);
        let invite = steps
            .iter()
            .position(|step| *step == Step::RecordInvitation);
        assert!(invitation_precedes_leaf_start(steps));
        assert!(matches!((enable, invite), (Some(enable), Some(invite)) if enable < invite));
    }

    #[test]
    fn a_failed_or_executed_probe_is_not_an_old_binary() {
        assert!(classify_renewal_help(2, b"error: unexpected argument '--defer-start'\n").is_err());
        let ran = br#"{"schema":"aegis.own-server.lifecycle.v1","action":"configure-certificate-renewal","enabled":true}"#;
        assert!(classify_renewal_help(0, ran).is_err());
        assert!(classify_renewal_help(0, b"").is_err());
        assert!(classify_renewal_help(0, b"Usage: aegis-server own-server status\n").is_err());
        let glued = OLD_HELP.replace("--help", "--defer-start-now");
        assert_eq!(
            classify_renewal_help(0, glued.as_bytes()).unwrap(),
            LeafStart::Immediate
        );
        assert!(classify_renewal_help(0, &vec![b'x'; HELP_LIMIT + 1]).is_err());
    }

    #[test]
    fn refusal_says_choose_update_and_does_not_ask_for_another_reuse() {
        let error = renewal_refused(Lang::En);
        assert_eq!(error.code, ErrorCode::CommitApplied);
        assert!(error.detail.contains("choose update"));
        assert!(!error.detail.contains("reuse"));
        assert!(!error.to_string().contains("explicitly reuse"));
        let again = renewal_refused(Lang::Ru);
        assert_eq!(again.detail, error.detail);
        assert!(!again.detail.contains("reuse"));
        let hidden = help_transport_refusal("token hunter2secret");
        assert!(!hidden.contains("hunter2secret"));
        assert!(hidden.contains("choose update"));
        assert!(help_transport_refusal("timeout").contains("[timeout]"));
        assert!(!help_transport_refusal("timeout").contains("reuse"));
    }

    #[test]
    fn registry_timer_warning_is_the_exact_installer_phrase() {
        let stderr = format!(
            "{{\"progress\":\"invite\"}}\n{{\"detail\":\"{REGISTRY_TIMER_DETAIL}\",\"error\":\"command_failed\"}}\n"
        );
        assert!(registry_timer_off(stderr.as_bytes()));
        let secret = format!(
            "{{\"error\":\"command_failed\",\"detail\":\"{REGISTRY_TIMER_DETAIL} hunter2secret\"}}\n"
        );
        assert!(!registry_timer_off(secret.as_bytes()));
        assert!(!REGISTRY_TIMER_WARNING.contains("hunter2secret"));
        assert!(REGISTRY_TIMER_WARNING.ends_with(REGISTRY_TIMER_DETAIL));
        assert!(REGISTRY_TIMER_WARNING.starts_with("invitation registered"));
        let installer = include_str!("../installer/install-own-server.py");
        assert!(installer.contains(REGISTRY_TIMER_DETAIL));
        assert!(!LEAF_AFTER_INVITE.contains("reuse"));
        assert!(LEAF_AFTER_INVITE.contains("choose update"));
    }

    #[test]
    fn install_probes_before_the_invitation_and_starts_the_leaf_after_it() {
        let install = include_str!("install.rs");
        let life = include_str!("install_lifecycle.rs");
        let help = include_str!("lifecycle.rs");
        let probe = install.find("enable_leaf_before_invite(").expect("probe");
        let commit = install.find("run_remote_stderr(").expect("invite");
        let start = install.find("start_leaf_after_invite(").expect("start");
        assert!(probe < commit && commit < start);
        assert!(help.contains("configure-certificate-renewal --help"));
        assert!(!help.contains("configure-certificate-renewal --help --defer-start"));
        let enable = life
            .find("async fn enable_leaf_before_invite")
            .expect("enable");
        let end = life[enable..]
            .find("\nasync fn probe_leaf")
            .map(|offset| enable + offset)
            .unwrap_or(life.len());
        let body = &life[enable..end];
        assert!(body.find("probe_leaf(").unwrap() < body.find("label_invitation(").unwrap());
        assert!(body.contains("LeafStart::Immediate"));
        assert!(body.contains("None, true"));
        assert!(life.contains("LEAF_AFTER_INVITE"));
        assert!(life.contains("LeafStart::Deferred"));
    }
}
