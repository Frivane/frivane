//! When the Linux and Windows clients renew an installed online device
//! certificate inside a running session, how failed attempts back off, and
//! the warnings a status or log line gives. Pure functions of the
//! certificate window and the wall clock: this module opens no store, sends
//! no request and grants no capture. Audit finding 32.

use serde::Serialize;

/// A scheduled attempt starts this long after the due instant, so a client
/// clock slightly ahead of the authority does not send a Renew the authority
/// refuses as early (at most a quarter of the renewal window).
pub const SKEW_MARGIN_SECS: u64 = 60;
/// First pause after a failed attempt (at most 1/16 of the renewal window).
pub const RETRY_FIRST_SECS: u64 = 60;
/// Longest pause between failed attempts (at most a quarter of the renewal
/// window), before the +/-20 % jitter.
pub const RETRY_CAP_SECS: u64 = 30 * 60;
/// Expiry warnings start this long before `not_after` (at most a tenth of
/// the lifetime, so short certificates are not always "expiring").
pub const NEAR_EXPIRY_MAX_SECS: u64 = 3 * 24 * 60 * 60;
/// No completed renewal and no journaled request this long after the first
/// scheduled attempt means nobody is renewing (at most 1/8 of the window).
pub const OVERDUE_GRACE_MAX_SECS: u64 = 15 * 60;
/// The in-session renewer re-reads the protected status at most this far
/// apart (1/120 of the lifetime for short certificates, at least 1 s).
pub const CHECK_MAX_SECS: u64 = 30;
/// Repeat an unchanged expiry warning in the log at most this often.
pub const WARNING_REPEAT_SECS: u64 = 60 * 60;

/// The library's due instant: two thirds of the lifetime after `not_before`
/// (`aegis_core::secure_channel::enrollment::renewal_due_unix`, saturating).
pub fn renewal_due_at(not_before: u64, not_after: u64) -> u64 {
    let lifetime = u128::from(not_after.saturating_sub(not_before));
    not_before.saturating_add(u64::try_from(lifetime * 2 / 3).unwrap_or(u64::MAX))
}

fn window(not_before: u64, not_after: u64) -> u64 {
    not_after.saturating_sub(renewal_due_at(not_before, not_after))
}

/// The first in-session attempt: the due instant plus the skew margin.
pub fn first_attempt_at(not_before: u64, not_after: u64) -> u64 {
    let due = renewal_due_at(not_before, not_after);
    due.saturating_add(SKEW_MARGIN_SECS.min(window(not_before, not_after) / 4))
}

/// Pause after the `failures`-th consecutive failed attempt (1-based):
/// doubling from `RETRY_FIRST_SECS` to `RETRY_CAP_SECS`, both scaled down
/// for short certificates so several attempts fit before expiry. `unit` in
/// [0, 1] spreads devices that failed together by +/-20 %.
pub fn retry_delay_secs(not_before: u64, not_after: u64, failures: u32, unit: f64) -> u64 {
    let window = window(not_before, not_after);
    let first = RETRY_FIRST_SECS.min(window / 16).max(1);
    let cap = RETRY_CAP_SECS.min(window / 4).max(first);
    let doublings = failures.saturating_sub(1).min(32);
    let base = first.saturating_mul(1u64 << doublings).min(cap);
    let jitter = 0.8 + 0.4 * unit.clamp(0.0, 1.0);
    ((base as f64 * jitter).round() as u64).max(1)
}

/// How often the in-session renewer re-reads the protected status.
pub fn check_interval_secs(not_before: u64, not_after: u64) -> u64 {
    (not_after.saturating_sub(not_before) / 120).clamp(1, CHECK_MAX_SECS)
}

/// From this instant on the certificate is "expiring soon".
pub fn near_expiry_at(not_before: u64, not_after: u64) -> u64 {
    let lifetime = not_after.saturating_sub(not_before);
    not_after.saturating_sub(NEAR_EXPIRY_MAX_SECS.min(lifetime / 10))
}

/// From this instant on a due certificate with no journaled request and no
/// renewal is "overdue": nobody attempted it.
pub fn overdue_at(not_before: u64, not_after: u64) -> u64 {
    first_attempt_at(not_before, not_after)
        .saturating_add(OVERDUE_GRACE_MAX_SECS.min(window(not_before, not_after) / 8))
}

/// A closed warning about the installed certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateWarning {
    /// A renewal request was started and has not completed.
    RenewalFailed,
    /// Renewal is well past its scheduled start and nothing attempted it.
    RenewalOverdue,
    /// Less than `NEAR_EXPIRY_MAX_SECS` (or a tenth of the lifetime) left.
    ExpiringSoon,
    /// The certificate is no longer valid; the tunnel cannot run.
    Expired,
}

impl CertificateWarning {
    pub const fn code(self) -> &'static str {
        match self {
            Self::RenewalFailed => "renewal_failed",
            Self::RenewalOverdue => "renewal_overdue",
            Self::ExpiringSoon => "expiring_soon",
            Self::Expired => "expired",
        }
    }
}

/// The strongest warning that the protected store alone supports at `now`.
/// `renewal_incomplete` is a journaled request or retained response.
pub fn status_warning(
    now: u64,
    not_before: u64,
    not_after: u64,
    renewal_incomplete: bool,
) -> Option<CertificateWarning> {
    if now >= not_after {
        Some(CertificateWarning::Expired)
    } else if now >= near_expiry_at(not_before, not_after) {
        Some(CertificateWarning::ExpiringSoon)
    } else if renewal_incomplete && now >= renewal_due_at(not_before, not_after) {
        Some(CertificateWarning::RenewalFailed)
    } else if now >= overdue_at(not_before, not_after) {
        Some(CertificateWarning::RenewalOverdue)
    } else {
        None
    }
}

/// Whole days left (0 when less than a day), as the private log keeps it.
pub fn days_left(seconds_left: u64) -> u64 {
    seconds_left / 86_400
}

/// "9 days", "1 day", "5 hours", "12 minutes" or "30 seconds".
pub fn remaining_text(seconds_left: u64) -> String {
    let (value, unit) = if seconds_left >= 86_400 {
        (seconds_left / 86_400, "day")
    } else if seconds_left >= 3_600 {
        (seconds_left / 3_600, "hour")
    } else if seconds_left >= 60 {
        (seconds_left / 60, "minute")
    } else {
        (seconds_left, "second")
    };
    format!("{value} {unit}{}", if value == 1 { "" } else { "s" })
}

/// Operator text for a warning. `renewal_failed` adds that fact to an
/// expiring certificate, whose code takes precedence.
pub fn message(warning: CertificateWarning, seconds_left: u64, renewal_failed: bool) -> String {
    let left = remaining_text(seconds_left);
    match warning {
        CertificateWarning::RenewalFailed => format!("certificate renewal failed; {left} left"),
        CertificateWarning::RenewalOverdue => {
            format!("certificate renewal is overdue and was not attempted; {left} left")
        }
        CertificateWarning::ExpiringSoon if renewal_failed => {
            format!("certificate expires soon and its renewal failed; {left} left")
        }
        CertificateWarning::ExpiringSoon => format!("certificate expires soon; {left} left"),
        CertificateWarning::Expired => {
            "certificate expired; the tunnel is stopped until the device is enrolled again".into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;

    #[test]
    fn thirty_day_certificate_is_tried_at_twenty_days_plus_skew_margin() {
        let (nb, na) = (1_000_000, 1_000_000 + 30 * DAY);
        assert_eq!(renewal_due_at(nb, na), nb + 20 * DAY);
        assert_eq!(
            renewal_due_at(nb, na),
            aegis_core::secure_channel::enrollment::renewal_due_unix(nb, na)
        );
        assert_eq!(first_attempt_at(nb, na), nb + 20 * DAY + SKEW_MARGIN_SECS);
        assert_eq!(check_interval_secs(nb, na), CHECK_MAX_SECS);
        assert_eq!(near_expiry_at(nb, na), na - 3 * DAY);
        assert_eq!(overdue_at(nb, na), first_attempt_at(nb, na) + 15 * 60);
    }

    #[test]
    fn retry_pause_doubles_to_its_cap_and_jitter_stays_bounded() {
        let (nb, na) = (0, 30 * DAY);
        let plain: Vec<u64> = (1..=8).map(|n| retry_delay_secs(nb, na, n, 0.5)).collect();
        assert_eq!(plain, [60, 120, 240, 480, 960, 1800, 1800, 1800]);
        assert_eq!(retry_delay_secs(nb, na, 1, 0.0), 48);
        assert_eq!(retry_delay_secs(nb, na, 1, 1.0), 72);
        assert_eq!(retry_delay_secs(nb, na, 40, 1.0), 2160);
        assert_eq!(retry_delay_secs(nb, na, u32::MAX, 0.5), RETRY_CAP_SECS);
        // A failure count of zero (never used) behaves like the first.
        assert_eq!(retry_delay_secs(nb, na, 0, 0.5), 60);
    }

    #[test]
    fn short_certificates_scale_the_schedule_to_fit_several_attempts() {
        // 60 s lifetime: due at 40 s, 20 s window.
        let (nb, na) = (1_000, 1_060);
        assert_eq!(first_attempt_at(nb, na), 1_045);
        assert_eq!(check_interval_secs(nb, na), 1);
        assert_eq!(retry_delay_secs(nb, na, 1, 0.5), 1);
        assert_eq!(retry_delay_secs(nb, na, 9, 0.5), 5);
        assert_eq!(near_expiry_at(nb, na), 1_054);
        // Degenerate windows never panic or wait zero seconds.
        assert_eq!(retry_delay_secs(5, 5, 3, 0.0), 1);
        assert_eq!(first_attempt_at(10, 5), 10);
        assert_eq!(check_interval_secs(10, 5), 1);
    }

    #[test]
    fn warnings_follow_the_window_with_expiry_strongest() {
        let (nb, na) = (0, 30 * DAY);
        let due = 20 * DAY;
        assert_eq!(status_warning(due - 1, nb, na, false), None);
        assert_eq!(status_warning(due, nb, na, false), None);
        assert_eq!(
            status_warning(due, nb, na, true),
            Some(CertificateWarning::RenewalFailed)
        );
        assert_eq!(
            status_warning(overdue_at(nb, na), nb, na, false),
            Some(CertificateWarning::RenewalOverdue)
        );
        assert_eq!(
            status_warning(na - 3 * DAY, nb, na, true),
            Some(CertificateWarning::ExpiringSoon)
        );
        assert_eq!(
            status_warning(na, nb, na, false),
            Some(CertificateWarning::Expired)
        );
        // A journal before the due instant is not a failed renewal.
        assert_eq!(status_warning(due - 1, nb, na, true), None);
    }

    #[test]
    fn messages_name_the_failure_and_the_time_left() {
        assert_eq!(
            message(CertificateWarning::RenewalFailed, 9 * DAY + 5, true),
            "certificate renewal failed; 9 days left"
        );
        assert_eq!(
            message(CertificateWarning::ExpiringSoon, DAY, true),
            "certificate expires soon and its renewal failed; 1 day left"
        );
        assert_eq!(
            message(CertificateWarning::ExpiringSoon, 5 * 3_600 + 59, false),
            "certificate expires soon; 5 hours left"
        );
        assert_eq!(remaining_text(60), "1 minute");
        assert_eq!(remaining_text(1), "1 second");
        assert_eq!(remaining_text(0), "0 seconds");
        assert_eq!(days_left(DAY - 1), 0);
        assert_eq!(days_left(9 * DAY + 5), 9);
        assert!(message(CertificateWarning::Expired, 0, false).contains("enrolled again"));
        assert_eq!(
            serde_json::to_value(CertificateWarning::RenewalOverdue).unwrap(),
            CertificateWarning::RenewalOverdue.code()
        );
    }
}
