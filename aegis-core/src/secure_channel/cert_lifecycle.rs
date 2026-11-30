//! Read-only public certificate lifetime observations, never a trust decision.
use aegis_own_server_policy::certificate_time::{observe, Kind};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use serde::Serialize;
use std::io;

#[derive(Debug, Serialize)]
pub struct CertificateLifetime {
    pub role: String,
    pub kind: Kind,
    pub not_before_unix_secs: u64,
    pub not_after_unix_secs: u64,
    pub seconds_left: u64,
    pub state: &'static str,
    pub action_required: bool,
    pub message: &'static str,
}

pub fn inspect_pem(role: &str, pem: &[u8], now: u64) -> io::Result<Vec<CertificateLifetime>> {
    if pem.is_empty() || pem.len() > 64 * 1024 {
        return Err(invalid());
    }
    let mut result = Vec::new();
    for der in CertificateDer::pem_slice_iter(pem) {
        if result.len() == 8 {
            return Err(invalid());
        }
        let der = der.map_err(|_| invalid())?;
        let params = rcgen::CertificateParams::from_ca_cert_der(&der).map_err(|_| invalid())?;
        let start = u64::try_from(params.not_before.unix_timestamp()).map_err(|_| invalid())?;
        let end = u64::try_from(params.not_after.unix_timestamp()).map_err(|_| invalid())?;
        let kind = match params.is_ca {
            rcgen::IsCa::Ca(_) => Kind::Ca,
            _ => Kind::ServerLeaf,
        };
        result.push(from_window(role, start, end, kind, now)?);
    }
    if result.is_empty() {
        return Err(invalid());
    }
    Ok(result)
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "certificate lifetime inspection refused",
    )
}

fn from_window(
    role: &str,
    start: u64,
    end: u64,
    kind: Kind,
    now: u64,
) -> io::Result<CertificateLifetime> {
    let timing = observe(start, end, kind, now).map_err(|_| invalid())?;
    let state = timing.state.as_str();
    let message = match state {
        "not_yet_valid" => "Certificate is not valid yet; check the clock without bypassing TLS validation.",
        "expired" => "Certificate expired; use verified local owner recovery, never disable TLS checks.",
        "critical" | "expiring" => "Certificate is approaching expiry under certificate-time v2; inspect renewal or CA recovery. Binary updates do not rotate certificates.",
        _ => "Certificate currently valid; this is local inspection, not network readiness.",
    };
    Ok(CertificateLifetime {
        role: role.into(),
        kind,
        not_before_unix_secs: start,
        not_after_unix_secs: end,
        seconds_left: timing.seconds_left,
        state,
        action_required: state != "valid",
        message,
    })
}

#[cfg(test)]
mod tests;
