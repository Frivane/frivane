//! The library here is compiled without cfg(test), like an installed consumer.
#[cfg(not(feature = "research-export"))]
#[test]
fn release_consumers_cannot_open_research_sinks_without_feature() {
    use aegis_core::{research_export as shaping, routing_export as routing};
    let dir = tempfile::tempdir().unwrap();
    let shaping = shaping::Exporter::open(&shaping::ExportConfig {
        path: dir.path().join("shaping.jsonl"),
        works: vec![shaping::ResearchWork::BitTraps],
        max_bytes: 65536,
    });
    assert!(shaping
        .err()
        .unwrap()
        .to_string()
        .contains("research-export"));
    assert!(routing::Exporter::open(&routing::ExportConfig {
        path: dir.path().join("routing.jsonl"),
        works: vec![routing::Work::NonStationaryBandits],
        max_bytes: 65536,
    })
    .is_err());
    use aegis_core::traffic_privacy::research_export as privacy;
    assert!(privacy::Exporter::open(&privacy::ExportConfig {
        path: dir.path().join("privacy.jsonl"),
        works: vec![privacy::ExportWork::MinimumEntropyCoupling],
        max_bytes: 65536,
    })
    .is_err());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}
