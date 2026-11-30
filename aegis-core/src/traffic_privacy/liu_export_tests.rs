use super::*;
use crate::traffic_privacy::research_export::{ExportConfig, ExportWork, Exporter, Row};
use rand::{rngs::StdRng, SeedableRng};

#[tokio::test]
async fn actual_liu_sender_refuses_exhausted_export_before_batch_write() {
    let p = prepared().await;
    let d = PreparedDirection {
        settings: p.settings.clone(),
        channel: p.channels[1].clone(),
        class: 0,
        descriptor: [9; 32],
    };
    let dir = tempfile::tempdir_in(".").unwrap();
    let path = dir.path().join("bounded.jsonl");
    let exporter = Exporter::open(&ExportConfig {
        path: path.clone(),
        works: vec![ExportWork::RateDistortionForEncryptedTraffic],
        max_bytes: 1024,
    })
    .unwrap();
    let session = exporter
        .session(ExportWork::RateDistortionForEncryptedTraffic)
        .unwrap();
    let mut wire = Vec::new();
    let error = send_frames_observed(
        &[1u8; 256][..],
        &mut wire,
        &d,
        Instant::now() + Duration::from_secs(2),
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

#[tokio::test]
async fn actual_liu_ready_batch_export_preserves_wire_rng_and_context_privacy() {
    let p = prepared().await;
    let d = PreparedDirection {
        settings: p.settings.clone(),
        channel: p.channels[1].clone(),
        class: 0,
        descriptor: [9; 32],
    };
    tokio::time::pause();
    let dir = tempfile::tempdir_in(".").unwrap();
    let path = dir.path().join("liu.jsonl");
    let exporter = Exporter::open(&ExportConfig {
        path: path.clone(),
        works: vec![ExportWork::RateDistortionForEncryptedTraffic],
        max_bytes: 1_048_576,
    })
    .unwrap();
    let session = exporter
        .session(ExportWork::RateDistortionForEncryptedTraffic)
        .unwrap();
    let payload = vec![0xa5; 131];
    let mut wires = Vec::new();
    let mut next = Vec::new();
    for export in [None, Some(session)] {
        let mut rng = StdRng::seed_from_u64(832);
        let mut wire = Vec::new();
        send_frames_observed(
            payload.as_slice(),
            &mut wire,
            &d,
            Instant::now() + Duration::from_secs(2),
            Arc::new(Completion::default()),
            &export,
            &mut rng,
        )
        .await
        .unwrap();
        let mut decoded = Vec::new();
        receive_frames(
            wire.as_slice(),
            &mut decoded,
            &d,
            Instant::now() + Duration::from_secs(2),
            Arc::new(Completion::default()),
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
    assert!(!text.contains("target.test"));
    let rows: Vec<Row> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        rows.iter()
            .filter(|r| matches!(r.observation, Event::Draw { .. }))
            .count(),
        66
    );
    assert!(rows
        .iter()
        .any(|r| matches!(r.observation, Event::Draw { read_bytes: 1, .. })));
}
