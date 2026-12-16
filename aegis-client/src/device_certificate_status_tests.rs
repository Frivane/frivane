use super::*;
use std::io;

#[test]
fn expired_or_invalid_certificate_never_admits_a_tunnel() {
    for status in [
        CertificateStatus::at(200, 100, 200),
        CertificateStatus::at(201, 100, 200),
        CertificateStatus::Invalid,
    ] {
        let mut established = false;
        let result = status.admit().map(|_| established = true);
        assert!(result.is_err());
        assert!(!established);
    }
    assert_eq!(
        CertificateStatus::at(200, 100, 200).admit(),
        Err(DeviceRefusal::Expired)
    );
    assert_eq!(DeviceRefusal::Expired.code(), "certificate_expired");
    assert_eq!(
        CertificateStatus::Invalid.admit(),
        Err(DeviceRefusal::Invalid)
    );
}

#[test]
fn clock_boundaries_match_the_protected_store_without_extending_expiry() {
    assert_eq!(
        CertificateStatus::at(99, 100, 200).admit(),
        Err(DeviceRefusal::NotYetValid)
    );
    assert!(CertificateStatus::at(100, 100, 200).admit().is_ok());
    assert!(CertificateStatus::at(199, 100, 200).admit().is_ok());
    assert_eq!(
        CertificateStatus::at(200, 100, 200).admit(),
        Err(DeviceRefusal::Expired)
    );
    assert_eq!(
        CertificateStatus::at(200, 200, 100),
        CertificateStatus::Invalid
    );
}

#[test]
fn warning_starts_strictly_inside_forty_eight_hours_and_ends_on_expiry() {
    let end = 1_000_000;
    assert_eq!(
        CertificateStatus::at(end - 48 * 3600 - 1, 100, end),
        CertificateStatus::Valid
    );
    assert_eq!(
        CertificateStatus::at(end - 48 * 3600, 100, end),
        CertificateStatus::Valid
    );
    assert_eq!(
        CertificateStatus::at(end - 48 * 3600 + 1, 100, end),
        CertificateStatus::ExpiringSoon
    );
    assert_eq!(
        CertificateStatus::at(end - 1, 100, end),
        CertificateStatus::ExpiringSoon
    );
    assert_eq!(
        CertificateStatus::at(end, 100, end).admit(),
        Err(DeviceRefusal::Expired)
    );
}

#[test]
fn a_typed_server_refusal_is_terminal_on_the_first_attempt() {
    let refusal = RefusalLatch::default();
    let mut attempts = 0;
    for _ in 0..10 {
        if refusal.reason().is_some() {
            break;
        }
        attempts += 1;
        let error = anyhow::Error::new(io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::AlertReceived(rustls::AlertDescription::CertificateExpired),
        ))
        .context("inner device TLS");
        assert_eq!(refusal.observe(&error), Some(DeviceRefusal::Expired));
    }
    assert_eq!(attempts, 1);
    assert_eq!(refusal.reason(), Some(DeviceRefusal::Expired));
    assert_eq!(
        refusal.observe(&DeviceRefusal::Rejected.into()),
        Some(DeviceRefusal::Expired)
    );
}

#[test]
fn network_and_server_trust_errors_are_not_device_refusals() {
    for kind in [
        io::ErrorKind::TimedOut,
        io::ErrorKind::ConnectionRefused,
        io::ErrorKind::UnexpectedEof,
        io::ErrorKind::PermissionDenied,
    ] {
        let latch = RefusalLatch::default();
        assert_eq!(latch.observe(&io::Error::from(kind).into()), None);
        assert_eq!(latch.reason(), None);
    }
    let local_server_expiry = anyhow::Error::new(rustls::Error::InvalidCertificate(
        rustls::CertificateError::Expired,
    ));
    assert_eq!(device_refusal(&local_server_expiry), None);
    assert_eq!(
        device_refusal(&anyhow::anyhow!(
            "certificate expired; revoked; auth failed"
        )),
        None
    );
    assert_eq!(
        device_refusal(
            &rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure).into()
        ),
        None
    );
}

#[test]
fn only_explicit_revocation_is_named_revoked() {
    for (alert, expected) in [
        (
            rustls::AlertDescription::CertificateRevoked,
            DeviceRefusal::Revoked,
        ),
        (
            rustls::AlertDescription::AccessDenied,
            DeviceRefusal::Rejected,
        ),
        (
            rustls::AlertDescription::BadCertificate,
            DeviceRefusal::Rejected,
        ),
        (
            rustls::AlertDescription::CertificateRequired,
            DeviceRefusal::Rejected,
        ),
    ] {
        assert_eq!(
            device_refusal(&rustls::Error::AlertReceived(alert).into()),
            Some(expected)
        );
        assert_eq!(DeviceRefusal::from_code(expected.code()), Some(expected));
    }
}

#[test]
fn shell_checks_rust_admission_before_establish_and_obeys_terminal_status() {
    let service = include_str!("../../android/shell/src/org/aegis/android/AegisVpnService.kt");
    let rebuild = service
        .split("private fun rebuild(): Rebuild")
        .nth(1)
        .unwrap();
    assert!(rebuild.find("nativePrepare").unwrap() < rebuild.find("establish(spec)").unwrap());
    assert!(service.contains("!model.retryAllowed"));
}

#[test]
fn terminal_status_json_is_an_error_and_disables_automatic_rebuilds() {
    for reason in [
        DeviceRefusal::Expired,
        DeviceRefusal::Revoked,
        DeviceRefusal::Rejected,
        DeviceRefusal::Invalid,
    ] {
        let rendered = crate::android_screen::render(&crate::android_screen::Snapshot {
            code: reason.code(),
            enrolled: true,
            lan: true,
            running: false,
            refused: true,
            renew: "idle",
            relay: "",
            transport: "auto",
            actual: "",
            language: "en",
            autostart: false,
            up_ms: 0,
            down_bps: 0,
            up_bps: 0,
            rtt_ms: None,
        });
        let status: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(status["code"], reason.code());
        assert_eq!(status["phase"], "error");
        assert_eq!(status["running"], false);
        assert_eq!(status["retry_allowed"], false);
    }
}

#[test]
fn only_a_marked_403_from_enrolled_quic_is_a_device_refusal() {
    use aegis_core::carrier_program::DEVICE_REFUSAL_HEADER;
    use http::{HeaderMap, HeaderValue, StatusCode};
    let marked = |value: &'static str| {
        let mut headers = HeaderMap::new();
        headers.insert(DEVICE_REFUSAL_HEADER, HeaderValue::from_static(value));
        headers
    };
    assert_eq!(
        enrolled_quic_refusal(StatusCode::FORBIDDEN, &marked("rejected")),
        Some(DeviceRefusal::Rejected)
    );
    // The prober page, another status or another value say nothing about the
    // device: a relay without this route or with an unreadable list sends them.
    assert_eq!(
        enrolled_quic_refusal(StatusCode::FORBIDDEN, &HeaderMap::new()),
        None
    );
    assert_eq!(
        enrolled_quic_refusal(StatusCode::NOT_FOUND, &marked("rejected")),
        None
    );
    assert_eq!(
        enrolled_quic_refusal(StatusCode::FORBIDDEN, &marked("revoked")),
        None
    );
    let error = anyhow::Error::new(DeviceRefusal::Rejected).context("enrolled QUIC");
    assert_eq!(device_refusal(&error), Some(DeviceRefusal::Rejected));
}
