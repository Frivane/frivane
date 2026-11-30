use super::*;
use aegis_core::traffic_privacy::research_export::{ExportConfig, ExportError, ExportWork};

#[tokio::test]
async fn native_relay_startup_export_is_explicit_exclusive_and_fail_closed() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (_keys, mut cfg) = config(profile());
    let dir = tempfile::tempdir_in(".").unwrap();
    let path = dir.path().join("private.jsonl");
    let ordinary = TunnelAuthKeyring::from_config_for_startup(&cfg)
        .await
        .unwrap();
    assert!(ordinary.research_export.is_none());
    assert!(!path.exists());
    cfg.transport.research_export = Some(ExportConfig {
        path: path.clone(),
        works: vec![ExportWork::RateDistortionForEncryptedTraffic],
        max_bytes: 1_048_576,
    });
    let observed = TunnelAuthKeyring::from_config_for_startup(&cfg)
        .await
        .unwrap();
    assert!(observed.research_export.is_some());
    let shared = observed.clone();
    let a = observed
        .research_export
        .as_ref()
        .unwrap()
        .session(ExportWork::RateDistortionForEncryptedTraffic)
        .unwrap();
    let b = shared
        .research_export
        .as_ref()
        .unwrap()
        .session(ExportWork::RateDistortionForEncryptedTraffic)
        .unwrap();
    a.record(
        0,
        aegis_core::traffic_privacy::research_export::Event::Outcome {
            outcome: aegis_core::traffic_privacy::research_export::Outcome::Refused,
        },
    )
    .unwrap();
    b.record(
        0,
        aegis_core::traffic_privacy::research_export::Event::Outcome {
            outcome: aegis_core::traffic_privacy::research_export::Outcome::Refused,
        },
    )
    .unwrap();
    let error = TunnelAuthKeyring::from_config_for_startup(&cfg)
        .await
        .err()
        .unwrap();
    assert!(matches!(
        error
            .downcast_ref::<std::io::Error>()
            .and_then(|e| e.get_ref())
            .and_then(|e| e.downcast_ref::<ExportError>()),
        Some(ExportError::Open)
    ));
    // No listener or readiness can be reached when the explicitly selected sink
    // cannot be opened; the original file is never truncated on restart.
    let before = std::fs::read(&path).unwrap();
    let (ready_tx, ready_rx) = oneshot::channel();
    assert!(crate::run_server_with_shutdown(
        cfg.clone(),
        Some(ready_tx),
        std::future::pending::<()>()
    )
    .await
    .is_err());
    assert!(ready_rx.await.is_err());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    cfg.transport.research_export.as_mut().unwrap().path = dir.path().join("missing/events.jsonl");
    assert!(TunnelAuthKeyring::from_config_for_startup(&cfg)
        .await
        .is_err());
}

#[test]
fn native_relay_config_check_rejects_foreign_work_and_never_opens_sink() {
    let (_keys, mut cfg) = config(profile());
    let dir = tempfile::tempdir_in(".").unwrap();
    let path = dir.path().join("never-opened.jsonl");
    cfg.transport.research_export = Some(ExportConfig {
        path: path.clone(),
        works: vec![ExportWork::MinimumEntropyCoupling],
        max_bytes: 1_048_576,
    });
    assert!(cfg.validate_auth_tokens().is_err());
    assert!(!path.exists());
    cfg.transport.research_export.as_mut().unwrap().works =
        vec![ExportWork::RateDistortionForEncryptedTraffic];
    cfg.validate_auth_tokens().unwrap();
    assert!(!path.exists());
    cfg.transport.inner_tls = None;
    assert!(cfg.validate_auth_tokens().is_err());
}
