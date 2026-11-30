use aegis_core::{carrier_runtime::PrivacySettings, traffic_privacy::channel_calibration::*};

fn profile() -> PrivacySettings {
    serde_json::from_value(serde_json::json!({
        "payload_bytes":2,"cadence_ms":1,"buffer_bytes":64,"max_wire_bytes":10000,
        "io_timeout_ms":10,"session_timeout_ms":1000,"max_queue_delay_ms":1000,
        "adaptive_channel":{"joint_counts":[[1,1]],"length_bin_upper":[1,2],
            "actions":[{"padded_bytes":2,"delay_ms":0}],"delay_cost_per_ms":0,"cost_budget":2,
            "optimizer_iterations":100,"optimizer_gap_millibits":1,"optimizer_timeout_ms":100,
            "buffer_bytes":64,"max_wire_bytes":10000,"io_timeout_ms":10,
            "session_timeout_ms":1000,"max_queue_delay_ms":1000}
    }))
    .unwrap()
}

fn artifact(p: &PrivacySettings) -> CalibrationArtifact {
    let mut training = Vec::new();
    let mut evaluation = Vec::new();
    for (i, direction) in [Direction::ClientToServer, Direction::ServerToClient]
        .into_iter()
        .enumerate()
    {
        for (j, list) in [&mut training, &mut evaluation].into_iter().enumerate() {
            let observer = ReadBinObserver::new(
                p,
                [7; 32],
                Scope {
                    direction,
                    class: 0,
                    purpose: Purpose::Tcp,
                    workload_sha256: [8; 32],
                },
                [1 + (i * 2 + j) as u8; 32],
            )
            .unwrap();
            observer.observe(1).unwrap();
            observer.observe(2).unwrap();
            observer.stop();
            list.push(observer.snapshot());
        }
    }
    CalibrationArtifact {
        version: 1,
        binary_sha256: [7; 32],
        maximum_evaluation_tv_millionths: 0,
        training,
        evaluation,
    }
}

#[test]
fn calibration_rejects_wrong_direction_alphabet_and_profile() {
    let p = profile();
    let a = artifact(&p);
    a.validate_for(&p).unwrap();
    let mut bad = a.clone();
    bad.evaluation[1].scope.direction = Direction::ClientToServer;
    assert!(bad.validate_for(&p).is_err());
    let mut bad = a.clone();
    bad.training[0].length_bin_upper = vec![2];
    assert!(bad.validate_for(&p).is_err());
    let mut changed = p.clone();
    changed.max_wire_bytes += 1;
    assert!(a.validate_for(&changed).is_err());
    let mut bad = a.clone();
    bad.evaluation[0].unit_sha256 = bad.training[0].unit_sha256;
    assert!(bad.validate_for(&p).is_err());
    let mut bad = a.clone();
    bad.training[1].counts = vec![1, 3];
    assert!(
        bad.validate_for(&p).is_err(),
        "common adaptive table needs both directional laws"
    );
    let mut bad = a;
    bad.evaluation[0].binary_sha256 = [9; 32];
    assert!(bad.validate_for(&p).is_err());
}

#[tokio::test]
async fn actual_adaptive_encoder_counts_reads_not_application_writes_or_wire_sizes() {
    use aegis_core::{carrier_runtime::ShapingCleanupOwner, secure_channel::relay_shaping};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::{Duration, Instant},
    };
    let p = profile();
    let observer = ReadBinObserver::new(
        &p,
        [7; 32],
        Scope {
            direction: Direction::ClientToServer,
            class: 0,
            purpose: Purpose::Tcp,
            workload_sha256: [8; 32],
        },
        [1; 32],
    )
    .unwrap();
    let owner = ShapingCleanupOwner::with_channel_observation(observer.clone());
    let (a, b) = tokio::io::duplex(4096);
    let deadline = Instant::now() + Duration::from_secs(1);
    let (a, b) = tokio::join!(
        relay_shaping::client_owned(a, Some(&p), deadline, Some(&owner)),
        relay_shaping::server(b, Some(&p), deadline)
    );
    let (mut a, mut b) = (a.unwrap(), b.unwrap());
    a.write_all(b"a").await.unwrap();
    assert_eq!(b.read_u8().await.unwrap(), b'a');
    a.write_all(b"bc").await.unwrap();
    let mut bytes = [0; 2];
    b.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"bc");
    let (x, y) = tokio::join!(a.shutdown(), b.shutdown());
    x.unwrap();
    y.unwrap();
    let mut end = Vec::new();
    a.read_to_end(&mut end).await.unwrap();
    b.read_to_end(&mut end).await.unwrap();
    drop((a, b));
    owner
        .cancel_and_join_until(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
    let r = observer.snapshot();
    assert_eq!(r.counts, vec![1, 1]);
    assert!(r.source_eof && r.stopped);
}

#[test]
fn liu_calibration_keeps_distinct_directional_laws_and_exact_read_alphabet() {
    let p: PrivacySettings = serde_json::from_value(serde_json::json!({
        "payload_bytes":2,"cadence_ms":1,"buffer_bytes":128,"max_wire_bytes":10000,
        "io_timeout_ms":10,"session_timeout_ms":1000,"max_queue_delay_ms":2000,
        "liu_channel":{"class_weights":[1],"client_to_server_counts":[[1,3]],
            "server_to_client_counts":[[3,1]],"target_classes":[],"unmatched_traffic_class":0,
            "policy_ack_class":0,"distortion_microunits":0,"optimizer_iterations":100,
            "optimizer_gap_millibits":1,"optimizer_timeout_ms":100,"wire_batch_bytes":128,
            "buffer_bytes":128,"max_wire_bytes":10000,"io_timeout_ms":10,
            "session_timeout_ms":1000,"max_queue_delay_ms":2000}
    }))
    .unwrap();
    let mut receipts = Vec::new();
    for (i, direction) in [
        Direction::ClientToServer,
        Direction::ServerToClient,
        Direction::ClientToServer,
        Direction::ServerToClient,
    ]
    .into_iter()
    .enumerate()
    {
        let observer = ReadBinObserver::new(
            &p,
            [7; 32],
            Scope {
                direction,
                class: 0,
                purpose: Purpose::PolicyAck,
                workload_sha256: [8; 32],
            },
            [i as u8 + 1; 32],
        )
        .unwrap();
        let lengths = if direction == Direction::ClientToServer {
            [1, 2, 2, 2]
        } else {
            [1, 1, 1, 2]
        };
        for n in lengths {
            observer.observe(n).unwrap();
        }
        observer.stop();
        receipts.push(observer.snapshot());
    }
    let artifact = CalibrationArtifact {
        version: 1,
        binary_sha256: [7; 32],
        maximum_evaluation_tv_millionths: 0,
        training: receipts[..2].to_vec(),
        evaluation: receipts[2..].to_vec(),
    };
    let validated = artifact.validate_for(&p).unwrap();
    assert!(!validated.common_adaptive_table_matches_both_training_directions);
    let mut bad = artifact;
    bad.evaluation[0].read_alphabet_version = 1;
    assert!(bad.validate_for(&p).is_err());
}
