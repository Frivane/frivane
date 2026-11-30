use super::*;
use crate::traffic_privacy::research_export::{ExportConfig, ExportWork, Exporter, Row};

#[tokio::test]
async fn actual_cover_sender_refuses_exhausted_export_without_record_prefix() {
    let s = settings();
    let model = s.model().unwrap();
    let profile = s.descriptor().unwrap();
    let dir = tempfile::tempdir_in(".").unwrap();
    let path = dir.path().join("bounded.jsonl");
    let exporter = Exporter::open(&ExportConfig {
        path: path.clone(),
        works: vec![ExportWork::MinimumEntropyCoupling],
        max_bytes: 1024,
    })
    .unwrap();
    let session = exporter
        .session(ExportWork::MinimumEntropyCoupling)
        .unwrap();
    let mut wire = Vec::new();
    let error = send_records_observed(
        &b"x"[..],
        &mut wire,
        &s,
        &model,
        &profile,
        material(7, 1),
        Instant::now() + Duration::from_secs(10),
        Arc::new(Completion::default()),
        &Some(session),
        &mut StdRng::seed_from_u64(1),
    )
    .await
    .unwrap_err();
    assert!(research_export::error(&error).is_some());
    assert!(wire.is_empty());
    assert!(std::fs::metadata(path).unwrap().len() <= 1024);
}
use rand::RngCore;

#[tokio::test]
async fn actual_conditional_and_memoryless_cover_export_preserves_tokens_decode_end_and_rng() {
    for s in [settings(), conditional_settings()] {
        let model = s.model().unwrap();
        let profile = s.descriptor().unwrap();
        let dir = tempfile::tempdir_in(".").unwrap();
        let path = dir.path().join("cover.jsonl");
        let exporter = Exporter::open(&ExportConfig {
            path: path.clone(),
            works: vec![ExportWork::MinimumEntropyCoupling],
            max_bytes: 16_777_216,
        })
        .unwrap();
        let session = exporter
            .session(ExportWork::MinimumEntropyCoupling)
            .unwrap();
        tokio::time::pause();
        let payload = b"complete-record-data";
        let mut wires = Vec::new();
        let mut next = Vec::new();
        for export in [None, Some(session)] {
            let mut rng = StdRng::seed_from_u64(752);
            let mut wire = Vec::new();
            send_records_observed(
                &payload[..],
                &mut wire,
                &s,
                &model,
                &profile,
                material(7, 1),
                Instant::now() + Duration::from_secs(10),
                Arc::new(Completion::default()),
                &export,
                &mut rng,
            )
            .await
            .unwrap();
            let mut decoded = Vec::new();
            receive_records_observed(
                wire.as_slice(),
                &mut decoded,
                &s,
                &model,
                &profile,
                material(7, 1),
                Instant::now() + Duration::from_secs(10),
                Arc::new(Completion::default()),
                &export,
            )
            .await
            .unwrap();
            assert_eq!(decoded, payload);
            next.push(rng.next_u64());
            wires.push(wire);
        }
        assert_eq!(wires[0], wires[1]);
        assert_eq!(next[0], next[1]);
        let text = std::fs::read_to_string(path).unwrap();
        assert!(!text.contains("complete-record-data"));
        let rows: Vec<Row> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(rows
            .iter()
            .any(|r| matches!(r.observation, Event::Decode { .. })));
        assert!(rows
            .iter()
            .any(|r| matches!(r.observation, Event::End { received: true, .. })));
        assert_eq!(
            rows.iter()
                .filter(|r| matches!(r.observation, Event::Token { .. }))
                .count(),
            2 * (payload.len().div_ceil(s.payload_bytes()) + 1) * s.horizon
        );
        tokio::time::resume();
    }
}
