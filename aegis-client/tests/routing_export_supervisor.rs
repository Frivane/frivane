use aegis_core::{
    brain::recent_routes::paper_bandit::PaperAlgorithm,
    research_export::ResearchWork,
    routing_export::{ExportConfig, ExportError, RoutingEvent, Work},
    RelayEndpointBanditSettings, ResearchSettings, Settings,
};

#[tokio::test]
async fn opt_in_capacity_error_wakes_supervisor_and_is_sticky() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("routing.jsonl");
    let mut settings = Settings {
        mode: aegis_core::Mode::Relay,
        ..Settings::default()
    };
    settings.relay.endpoint_bandit = Some(RelayEndpointBanditSettings {
        algorithm: PaperAlgorithm::SlidingWindow {
            rounds: 16,
            xi: 1.0,
        },
        max_profiles: 4,
        max_contexts_per_profile: 4,
        pre_auth_block_ms: 1000,
        dependency_policy: None,
        topology_snapshot: None,
    });
    // Opt-out performs no sink construction or filesystem access.
    aegis_client::routing_export::initialize(&settings).unwrap();
    assert!(aegis_client::routing_export::active().is_none());
    assert!(!path.exists());
    let shaping_path = dir.path().join("shaping.jsonl");
    settings.research = Some(ResearchSettings {
        tls_record_split: None,
        export: Some(aegis_core::research_export::ExportConfig {
            path: shaping_path.clone(),
            max_bytes: 1024,
            works: vec![ResearchWork::BitTraps],
        }),
        routing: None,
    });
    aegis_client::routing_export::initialize(&settings).unwrap();
    assert!(aegis_client::routing_export::active().is_none());
    assert!(!shaping_path.exists());
    assert!(!path.exists());
    settings.research = Some(ResearchSettings {
        tls_record_split: None,
        export: None,
        routing: Some(ExportConfig {
            path: path.clone(),
            max_bytes: 1024,
            works: vec![Work::NonStationaryBandits],
        }),
    });
    aegis_client::routing_export::initialize(&settings).unwrap();
    let sink = aegis_client::routing_export::active().unwrap();
    let event = RoutingEvent::Attempt {
        endpoint: 0,
        attempt: 0,
    };
    while sink.record(Work::NonStationaryBandits, 0, &event).is_ok() {}
    assert_eq!(
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            aegis_client::routing_export::failed()
        )
        .await
        .unwrap(),
        ExportError::Capacity
    );
    assert_eq!(sink.check(), Err(ExportError::Capacity));
    assert!(std::fs::metadata(path).unwrap().len() <= 1024);
}
