use super::*;
use crate::traffic_privacy::research_export::{ExportConfig, ExportWork, Exporter, Row};
use rand::{rngs::StdRng, SeedableRng};

#[tokio::test]
async fn actual_adaptive_sender_refuses_exhausted_export() {
    let p = prepared().await;
    let dir = tempfile::tempdir_in(".").unwrap();
    let path = dir.path().join("bounded.jsonl");
    let exporter = Exporter::open(&ExportConfig {
        path: path.clone(),
        works: vec![ExportWork::PrivacyAgainstStatisticalInference],
        max_bytes: 1024,
    })
    .unwrap();
    let session = exporter
        .session(ExportWork::PrivacyAgainstStatisticalInference)
        .unwrap();
    let mut wire = Vec::new();
    let error = send_frames_observed(
        &[1u8; 256][..],
        &mut wire,
        &p,
        Instant::now() + Duration::from_secs(2),
        Arc::new(Completion::default()),
        &Some(session),
        &mut StdRng::seed_from_u64(1),
    )
    .await
    .unwrap_err();
    assert!(research_export::error(&error).is_some());
    assert!(exporter
        .session(ExportWork::PrivacyAgainstStatisticalInference)
        .is_err());
    assert!(std::fs::metadata(path).unwrap().len() <= 1024);
}

#[tokio::test]
async fn actual_adaptive_sender_export_preserves_every_wire_byte_and_rng() {
    for objective in [
        None,
        Some(AdaptiveObjective::MaximumInformation {
            leakage_cap_millibits: 500,
            cost_gap: 1,
        }),
        Some(AdaptiveObjective::MinimaxInformation {
            leakage_gap_millibits: 100,
            cost_gap: 1,
            cap_programs: 8,
        }),
    ] {
        let mut s = settings();
        s.objective = objective;
        if objective.is_some() {
            s.cost_budget = 32;
        }
        let p = prepare(s, Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        equivalent_sender(p).await;
    }
}

async fn equivalent_sender(p: PreparedChannel) {
    tokio::time::pause();
    let dir = tempfile::tempdir_in(".").unwrap();
    let path = dir.path().join("adaptive.jsonl");
    let exporter = Exporter::open(&ExportConfig {
        path: path.clone(),
        works: vec![ExportWork::PrivacyAgainstStatisticalInference],
        max_bytes: 1_048_576,
    })
    .unwrap();
    let session = exporter
        .session(ExportWork::PrivacyAgainstStatisticalInference)
        .unwrap();
    let mut wires = Vec::new();
    let mut next = Vec::new();
    for export in [None, Some(session)] {
        let mut rng = StdRng::seed_from_u64(7351);
        let mut wire = Vec::new();
        send_frames_observed(
            &b"actual-read-not-application-write-length-padding"[..],
            &mut wire,
            &p,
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
            &p,
            Instant::now() + Duration::from_secs(2),
            Arc::new(Completion::default()),
        )
        .await
        .unwrap();
        assert_eq!(decoded, b"actual-read-not-application-write-length-padding");
        next.push(rng.next_u64());
        wires.push(wire);
    }
    assert_eq!(wires[0], wires[1]);
    assert_eq!(next[0], next[1]);
    let rows: Vec<Row> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let draws = rows
        .iter()
        .filter(|r| matches!(r.observation, Event::Draw { .. }))
        .count();
    assert_eq!(draws, 2);
    assert!(matches!(
        rows.last().unwrap().observation,
        Event::End {
            received: false,
            ..
        }
    ));
    tokio::time::resume();
}
