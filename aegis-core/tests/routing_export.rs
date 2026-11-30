#![cfg(feature = "research-export")]

use aegis_core::routing_export::{ExportConfig, ExportError, Exporter, RoutingEvent, Work};

#[test]
fn private_bounded_export_is_sticky_and_never_overwrites() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("routing.jsonl");
    let config = ExportConfig {
        path: path.clone(),
        max_bytes: 1024,
        works: vec![Work::NonStationaryBandits],
    };
    let mut sink = Exporter::open(&config).unwrap();
    let event = RoutingEvent::Attempt {
        endpoint: 1,
        attempt: 0,
    };
    sink.record(Work::NonStationaryBandits, 0, 0, &event)
        .unwrap();
    assert!(Exporter::open(&config).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    while sink
        .record(Work::NonStationaryBandits, 0, 1, &event)
        .is_ok()
    {}
    assert!(matches!(
        sink.record(Work::NonStationaryBandits, 0, 2, &event),
        Err(ExportError::Capacity)
    ));
    assert!(std::fs::metadata(path).unwrap().len() <= config.max_bytes);
}

#[test]
fn invalid_export_config_does_not_create_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("never-created");
    let config = ExportConfig {
        path: path.clone(),
        max_bytes: 1024,
        works: vec![],
    };
    assert!(Exporter::open(&config).is_err());
    assert!(!path.exists());
}
