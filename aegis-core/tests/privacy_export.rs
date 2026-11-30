//! Producer/security regressions; all files stay under the test worktree.
#![cfg(all(unix, feature = "research-export"))]
use aegis_core::traffic_privacy::research_export::{
    Event, ExportConfig, ExportError, ExportWork, Exporter,
};

#[test]
fn private_bounded_export_is_exclusive_and_failure_is_sticky() {
    let dir = tempfile::tempdir_in(".").unwrap();
    let config = ExportConfig {
        path: dir.path().join("events.jsonl"),
        works: vec![ExportWork::PrivacyAgainstStatisticalInference],
        max_bytes: 1024,
    };
    let exporter = Exporter::open(&config).unwrap();
    assert!(Exporter::open(&config).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&config.path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let session = exporter
        .session(ExportWork::PrivacyAgainstStatisticalInference)
        .unwrap();
    let mut failed = false;
    for _ in 0..100 {
        if let Err(e) = session.record(
            1,
            Event::End {
                record: 0,
                received: false,
            },
        ) {
            assert!(matches!(
                e.get_ref().and_then(|e| e.downcast_ref::<ExportError>()),
                Some(ExportError::Limit | ExportError::Stopped)
            ));
            failed = true;
            break;
        }
    }
    assert!(failed);
    assert!(session
        .record(
            1,
            Event::End {
                record: 0,
                received: false
            }
        )
        .is_err());
    assert!(exporter
        .session(ExportWork::PrivacyAgainstStatisticalInference)
        .is_err());
    assert!(std::fs::metadata(&config.path).unwrap().len() <= config.max_bytes);
}

#[test]
fn invalid_config_and_unopenable_file_refuse_without_side_effects() {
    let dir = tempfile::tempdir_in(".").unwrap();
    let mut config = ExportConfig {
        path: dir.path().join("absent/events"),
        works: vec![ExportWork::MinimumEntropyCoupling],
        max_bytes: 4096,
    };
    assert!(Exporter::open(&config).is_err());
    config.path = dir.path().join("never-created");
    config.works.clear();
    assert!(Exporter::open(&config).is_err());
    assert!(!config.path.exists());
}
