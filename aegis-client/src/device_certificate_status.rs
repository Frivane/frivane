//! Android admission and terminal device refusals. Certificate bounds come
//! from the protected identity store, never from unverified PEM metadata.
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DeviceRefusal {
    #[error("device certificate expired")]
    Expired,
    #[error("device certificate revoked")]
    Revoked,
    #[error("device authorization rejected")]
    Rejected,
    #[error("valid device certificate unavailable")]
    Invalid,
    #[error("device certificate not yet valid")]
    NotYetValid,
}

impl DeviceRefusal {
    pub fn code(self) -> &'static str {
        match self {
            Self::Expired => "certificate_expired",
            Self::Revoked => "certificate_revoked",
            Self::Rejected => "device_authorization_rejected",
            Self::Invalid => "certificate_invalid",
            Self::NotYetValid => "certificate_not_yet_valid",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "certificate_expired" => Some(Self::Expired),
            "certificate_revoked" => Some(Self::Revoked),
            "device_authorization_rejected" => Some(Self::Rejected),
            "certificate_invalid" => Some(Self::Invalid),
            "certificate_not_yet_valid" => Some(Self::NotYetValid),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateStatus {
    Valid,
    ExpiringSoon,
    Expired,
    NotYetValid,
    Invalid,
}

impl CertificateStatus {
    /// Same strict [not_before, not_after) as store::online_status. The
    /// renewal scheduler's skew margin delays renewal; it grants no extra
    /// certificate lifetime and must not extend not_after here.
    pub fn at(now: u64, not_before: u64, not_after: u64) -> Self {
        if not_before >= not_after {
            Self::Invalid
        } else if now >= not_after {
            Self::Expired
        } else if now < not_before {
            Self::NotYetValid
        } else if not_after - now < 48 * 3600 {
            Self::ExpiringSoon
        } else {
            Self::Valid
        }
    }

    pub fn admit(self) -> Result<(), DeviceRefusal> {
        match self {
            Self::Valid | Self::ExpiringSoon => Ok(()),
            Self::Expired => Err(DeviceRefusal::Expired),
            Self::NotYetValid => Err(DeviceRefusal::NotYetValid),
            Self::Invalid => Err(DeviceRefusal::Invalid),
        }
    }
}

/// Remote TLS certificate alerts concern the certificate this client sent.
/// They count after the handshake only: every client handshake retypes the
/// alert that ended it (`aegis_core::unproven_alert`), since the server was
/// not verified yet.
/// Local InvalidCertificate errors concern the server and stay separate.
/// QUIC closes before authentication are deliberately not interpreted here.
pub fn device_refusal(error: &anyhow::Error) -> Option<DeviceRefusal> {
    error.chain().find_map(refusal_source)
}

fn refusal_source(source: &(dyn std::error::Error + 'static)) -> Option<DeviceRefusal> {
    if let Some(reason) = source.downcast_ref::<DeviceRefusal>() {
        return Some(*reason);
    }
    // io::Error's source implementation can skip the wrapped error itself.
    if let Some(inner) = source
        .downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::get_ref)
    {
        if let Some(reason) = refusal_source(inner) {
            return Some(reason);
        }
    }
    match source.downcast_ref::<rustls::Error>() {
        Some(rustls::Error::AlertReceived(alert)) => alert_refusal(*alert),
        _ => None,
    }
}

/// The refusal a TLS alert names, if it is about the client certificate. The
/// caller has established that the verified server sent it.
pub fn alert_refusal(alert: rustls::AlertDescription) -> Option<DeviceRefusal> {
    use rustls::AlertDescription as Alert;
    match alert {
        Alert::CertificateExpired => Some(DeviceRefusal::Expired),
        Alert::CertificateRevoked => Some(DeviceRefusal::Revoked),
        Alert::AccessDenied
        | Alert::BadCertificate
        | Alert::UnsupportedCertificate
        | Alert::CertificateUnknown
        | Alert::UnknownCA
        | Alert::CertificateRequired => Some(DeviceRefusal::Rejected),
        _ => None,
    }
}

/// Enrolled QUIC's answer to a device that the verified relay does not list.
/// The outer QUIC handshake has already authenticated the relay, so this is
/// as trustworthy as an inner TLS alert; the relay's prober page is not it.
pub fn enrolled_quic_refusal(
    status: http::StatusCode,
    headers: &http::HeaderMap,
) -> Option<DeviceRefusal> {
    let marked = headers
        .get(aegis_core::carrier_program::DEVICE_REFUSAL_HEADER)
        .is_some_and(|value| value == "rejected");
    (status == http::StatusCode::FORBIDDEN && marked).then_some(DeviceRefusal::Rejected)
}

/// First refusal wins for this attempt. Concurrent flows observe it before
/// opening another relay; the session owner then drops the interface.
#[derive(Default)]
pub struct RefusalLatch(AtomicU8);

impl RefusalLatch {
    pub fn reason(&self) -> Option<DeviceRefusal> {
        match self.0.load(Ordering::Acquire) {
            1 => Some(DeviceRefusal::Expired),
            2 => Some(DeviceRefusal::Revoked),
            3 => Some(DeviceRefusal::Rejected),
            4 => Some(DeviceRefusal::Invalid),
            5 => Some(DeviceRefusal::NotYetValid),
            _ => None,
        }
    }

    pub fn refuse(&self, reason: DeviceRefusal) -> DeviceRefusal {
        let value = match reason {
            DeviceRefusal::Expired => 1,
            DeviceRefusal::Revoked => 2,
            DeviceRefusal::Rejected => 3,
            DeviceRefusal::Invalid => 4,
            DeviceRefusal::NotYetValid => 5,
        };
        let _ = self
            .0
            .compare_exchange(0, value, Ordering::AcqRel, Ordering::Acquire);
        self.reason().unwrap_or(reason)
    }

    pub fn observe(&self, error: &anyhow::Error) -> Option<DeviceRefusal> {
        self.reason()
            .or_else(|| device_refusal(error).map(|reason| self.refuse(reason)))
    }
}

#[cfg(test)]
#[path = "device_certificate_status_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "device_refusal_group_tests.rs"]
mod group_tests;
