use super::*;
use std::io;

#[test]
fn certificate_and_ech_rejections_name_a_foreign_server() {
    let wrong_ca = anyhow::Error::new(rustls::Error::InvalidCertificate(
        rustls::CertificateError::UnknownIssuer,
    ))
    .context("inner TLS authentication");
    assert!(is_foreign_server(&wrong_ca));
    let in_io = anyhow::Error::new(io::Error::new(
        io::ErrorKind::InvalidData,
        rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName),
    ))
    .context("outer TLS");
    assert!(is_foreign_server(&in_io));
    let ech = anyhow::Error::new(EchNotAccepted("Rejected".into())).context("outer TLS");
    assert!(is_foreign_server(&ech));
}

#[test]
fn network_errors_and_device_refusals_are_not_foreign_servers() {
    for kind in [
        io::ErrorKind::TimedOut,
        io::ErrorKind::ConnectionRefused,
        io::ErrorKind::ConnectionReset,
    ] {
        assert!(!is_foreign_server(&io::Error::from(kind).into()));
    }
    let revoked: anyhow::Error =
        rustls::Error::AlertReceived(rustls::AlertDescription::CertificateRevoked).into();
    assert!(!is_foreign_server(&revoked));
    assert!(!is_foreign_server(&anyhow::anyhow!("invalid certificate")));
}

#[test]
fn the_everywhere_error_has_a_stable_code() {
    assert_eq!(
        crate::runtime_errors::anyhow_error_kind_code(&anyhow::Error::new(
            ForeignServersEverywhere {
                servers: vec!["a".into()]
            }
        )),
        Some(ForeignServersEverywhere::CODE)
    );
}

#[test]
fn a_certificate_alert_this_client_raised_in_quic_is_a_foreign_server() {
    let local = |alert: u8| -> anyhow::Error {
        anyhow::Error::new(quinn::ConnectionError::TransportError(
            quinn::TransportErrorCode::crypto(alert).into(),
        ))
        .context("enrolled QUIC TLS refused")
    };
    for alert in [42, 45, 46, 48, 51] {
        assert!(is_foreign_server(&local(alert)), "alert {alert}");
    }
    // unsupported_certificate: our own Ed25519 relay key, not a foreign server.
    assert!(!is_foreign_server(&local(43)));
    // The server refusing this device is a verdict, never a foreign server.
    let refused = anyhow::Error::new(quinn::ConnectionError::ConnectionClosed(
        quinn::ConnectionClose {
            error_code: quinn::TransportErrorCode::crypto(44),
            frame_type: None,
            reason: Default::default(),
        },
    ));
    assert!(!is_foreign_server(&refused));
}
