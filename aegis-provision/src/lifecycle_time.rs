//! Paired strict status policy. Legacy replies cannot opt into v2 piecemeal.
use crate::lifecycle::CertificateNotice;
use aegis_own_server_policy::certificate_time::{self, Kind};

pub(crate) fn policy_matches(schema: &str, policy: Option<&str>) -> bool {
    match policy {
        None => schema == crate::lifecycle::SCHEMA,
        Some(certificate_time::POLICY) => schema == certificate_time::STATUS_SCHEMA,
        _ => false,
    }
}

pub(crate) fn valid_notice(cert: &CertificateNotice, now: u64, v2: bool) -> bool {
    if !v2 {
        return cert.kind.is_none() && crate::lifecycle::valid_legacy_notice(cert, now);
    }
    let Some(kind) = cert.kind else { return false };
    if !["ca", "relay", "enrollment_outer", "enrollment_inner"].contains(&cert.role.as_str())
        || (cert.role == "ca" && kind != Kind::Ca)
    {
        return false;
    }
    let Ok(timing) = certificate_time::observe(
        cert.not_before_unix_secs,
        cert.not_after_unix_secs,
        kind,
        now,
    ) else {
        return false;
    };
    cert.state == timing.state.as_str()
        && cert.seconds_left == timing.seconds_left
        && cert.action_required == (cert.state != "valid")
}
