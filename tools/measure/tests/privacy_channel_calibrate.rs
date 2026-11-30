use aegis_core::{carrier_runtime::PrivacySettings, traffic_privacy::channel_calibration::*};
use sha2::{Digest, Sha256};

#[test]
fn actual_calibration_cli_binds_binary_exports_private_counts_and_never_overwrites() {
    let dir = tempfile::tempdir().unwrap();
    let binary = dir.path().join("binary");
    std::fs::write(&binary, b"fixed test binary identity").unwrap();
    let binary_hash: [u8; 32] = Sha256::digest(b"fixed test binary identity").into();
    let p: PrivacySettings = serde_json::from_value(serde_json::json!({
        "payload_bytes":2,"cadence_ms":1,"buffer_bytes":64,"max_wire_bytes":10000,
        "io_timeout_ms":10,"session_timeout_ms":1000,"max_queue_delay_ms":1000,
        "adaptive_channel":{"joint_counts":[[1,1]],"length_bin_upper":[1,2],
            "actions":[{"padded_bytes":2,"delay_ms":0}],"delay_cost_per_ms":0,"cost_budget":2,
            "optimizer_iterations":100,"optimizer_gap_millibits":1,"optimizer_timeout_ms":100,
            "buffer_bytes":64,"max_wire_bytes":10000,"io_timeout_ms":10,
            "session_timeout_ms":1000,"max_queue_delay_ms":1000}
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
            binary_hash,
            Scope {
                direction,
                class: 0,
                purpose: Purpose::Tcp,
                workload_sha256: [8; 32],
            },
            [i as u8 + 1; 32],
        )
        .unwrap();
        observer.observe(1).unwrap();
        observer.observe(2).unwrap();
        observer.stop();
        receipts.push(observer.snapshot());
    }
    let artifact = CalibrationArtifact {
        version: 1,
        binary_sha256: binary_hash,
        maximum_evaluation_tv_millionths: 0,
        training: receipts[..2].to_vec(),
        evaluation: receipts[2..].to_vec(),
    };
    let input = dir.path().join("input.json");
    std::fs::write(
        &input,
        serde_json::to_vec(&serde_json::json!({"profile":p,"artifact":artifact})).unwrap(),
    )
    .unwrap();
    let output = dir.path().join("output.json");
    let run = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_aegis-measure"))
            .arg("privacy-channel-calibrate")
            .arg("--input-json")
            .arg(&input)
            .arg("--binary-file")
            .arg(&binary)
            .arg("--output-json")
            .arg(&output)
            .output()
            .unwrap()
    };
    assert!(run().status.success());
    let bytes = std::fs::read(&output).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(report["validation"]["installed_capture_verified"], false);
    assert_eq!(
        report["artifact"]["training"][0]["counts"],
        serde_json::json!([1, 1])
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(!run().status.success());
    assert_eq!(std::fs::read(&output).unwrap(), bytes);
    std::fs::write(&binary, b"wrong binary").unwrap();
    assert!(!run().status.success());
}
