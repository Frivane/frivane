//! The icon returns by itself after its program was ended from outside: the
//! service keeps the tunnel up, and without the icon nobody could turn it off.
//!
//! A task of this person in Task Scheduler starts the program every minute
//! with `--watch`. It needs no administrator rights and lives outside the
//! program, so ending every Frivane process does not end it too. The task
//! exists only while "Start with Windows" is on and the person has not chosen
//! Quit: Quit removes it, opening Frivane or signing in brings it back.
//!
//! The task ends a day after it was last written and Task Scheduler then
//! deletes it. The running icon writes it again every hour, so a kit folder
//! deleted by hand leaves no task behind for longer than a day.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How long a written task lives without its icon.
pub(crate) const LEASE: Duration = Duration::from_secs(24 * 3600);
/// How often the running icon writes the task again.
pub(crate) const RENEW: Duration = Duration::from_secs(3600);

/// The end of the task written at `now`, in UTC for `EndBoundary`.
pub(crate) fn lease_end(now: SystemTime) -> String {
    let seconds = (now + LEASE)
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (days, rest) = (seconds / 86400, seconds % 86400);
    // Civil date from days since 1970-01-01 (proleptic Gregorian).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// Whether the running icon should write the task again.
pub(crate) fn renewal_due(last: Option<SystemTime>, now: SystemTime) -> bool {
    !last.is_some_and(|last| matches!(now.duration_since(last), Ok(age) if age < RENEW))
}

/// Started by the task: no menu, no balloon, and no second icon.
pub(crate) const FLAG: &str = "--watch";

/// One task per person: a name in the common folder belongs to its creator.
pub(crate) fn task_name(sid: &str) -> Option<String> {
    let plain = sid.starts_with("S-1-")
        && sid.len() < 185
        && sid
            .bytes()
            .all(|byte| byte.is_ascii_digit() || b"S-".contains(&byte));
    plain.then(|| format!("Frivane icon {sid}"))
}

/// The task for `schtasks /Create /XML`. The command line of schtasks cannot
/// ask for a start on battery power.
pub(crate) fn task_xml(program: &Path, sid: &str, until: &str) -> Option<String> {
    task_name(sid)?;
    let plain = until.len() == 20
        && until.ends_with('Z')
        && until
            .bytes()
            .all(|byte| byte.is_ascii_digit() || b"-T:Z".contains(&byte));
    if !plain {
        return None;
    }
    // The same rule as for the autostart value: absolute and without quotes.
    super::autostart::run_value(program)?;
    let program = escaped(program.to_str()?)?;
    Some(format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Shows the Frivane icon again if its program was ended. Turn off "Start with Windows" in the Frivane menu to remove this task.</Description></RegistrationInfo>
  <Triggers><TimeTrigger><Repetition><Interval>PT1M</Interval></Repetition><StartBoundary>2026-01-01T00:00:00</StartBoundary><EndBoundary>{until}</EndBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{sid}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DeleteExpiredTaskAfter>PT0S</DeleteExpiredTaskAfter>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author"><Exec><Command>{program}</Command><Arguments>{FLAG}</Arguments></Exec></Actions>
</Task>
"#
    ))
}

fn escaped(text: &str) -> Option<String> {
    if text.chars().any(char::is_control) {
        return None;
    }
    Some(
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;"),
    )
}

/// What a start by the task has to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Duty {
    /// Become the icon.
    Show,
    /// Frivane was removed or the person turned autostart off.
    Retire,
}

/// `installed`: `None` while Windows does not say.
pub(crate) fn duty(installed: Option<bool>, autostart: bool) -> Duty {
    if autostart && installed != Some(false) {
        Duty::Show
    } else {
        Duty::Retire
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn the_task_belongs_to_one_person_and_needs_no_rights() {
        assert_eq!(
            task_name(SID).as_deref(),
            Some("Frivane icon S-1-5-21-1-2-3-1001")
        );
        for sid in ["", "S-1-5-21\" /RU SYSTEM", "Administrators", "S-1-<x>"] {
            assert_eq!(task_name(sid), None, "{sid}");
        }
        let program = Path::new(r"C:\Kit & Co\aegis-tray.exe");
        let until = "2026-12-13T08:00:00Z";
        let xml = task_xml(program, SID, until).expect("task");
        for part in [
            r"<Command>C:\Kit &amp; Co\aegis-tray.exe</Command><Arguments>--watch</Arguments>",
            "<UserId>S-1-5-21-1-2-3-1001</UserId><LogonType>InteractiveToken</LogonType>",
            "<RunLevel>LeastPrivilege</RunLevel>",
            "<Interval>PT1M</Interval>",
            "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
            "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
            "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>",
            "<EndBoundary>2026-12-13T08:00:00Z</EndBoundary>",
            "<DeleteExpiredTaskAfter>PT0S</DeleteExpiredTaskAfter>",
        ] {
            assert!(xml.contains(part), "{part}");
        }
        for program in ["aegis-tray.exe", r#"C:\a"b\aegis-tray.exe"#, "C:\\a\nb.exe"] {
            assert_eq!(task_xml(Path::new(program), SID, until), None, "{program}");
        }
        for until in ["", "2026-12-13", "2026-12-13T08:00:00</EndBoundary>Z"] {
            assert_eq!(task_xml(program, SID, until), None, "{until}");
        }
    }

    #[test]
    fn a_task_without_its_icon_ends_a_day_after_it_was_written() {
        let at = |seconds: u64| UNIX_EPOCH + Duration::from_secs(seconds);
        // Written at 2026-12-12T00:00:00Z, on the leap day of 2028 and on
        // the last day of 2027.
        assert_eq!(lease_end(at(1797033600)), "2026-12-13T00:00:00Z");
        assert_eq!(lease_end(at(1835395201)), "2028-03-01T00:00:01Z");
        assert_eq!(lease_end(at(1830256205)), "2028-01-01T12:30:05Z");
        let now = at(1797033600);
        assert!(renewal_due(None, now));
        assert!(!renewal_due(Some(now - RENEW / 2), now));
        assert!(renewal_due(Some(now - RENEW), now));
        // A clock set back must not stop the renewal.
        assert!(renewal_due(Some(now + RENEW), now));
        assert!(RENEW * 12 <= LEASE);
    }

    #[test]
    fn the_icon_returns_only_while_frivane_is_installed_and_wanted() {
        assert_eq!(duty(Some(true), true), Duty::Show);
        // Windows did not answer: an icon with an error beats none.
        assert_eq!(duty(None, true), Duty::Show);
        assert_eq!(duty(Some(true), false), Duty::Retire);
        assert_eq!(duty(Some(false), true), Duty::Retire);
    }
}
