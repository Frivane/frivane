use std::process::Command;

#[test]
fn pacing_availability_consumer_reports_refusal_without_claiming_measurement() {
    let output = Command::new(env!("CARGO_BIN_EXE_aegis-measure"))
        .args([
            "poisson-pacing-availability",
            "--mean-interval-us",
            "1000",
            "--max-gap-us",
            "20000",
            "--payload-bytes",
            "64",
            "--max-wire-bytes",
            "100000000",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["tail_budget"]["within_budget"], false);
    assert_eq!(report["measured_availability"], false);
    assert_eq!(report["whole_wire_law"], false);
    assert!(
        report["tail_budget"]["session_refusal_probability"]
            .as_f64()
            .unwrap()
            > 0.000001
    );
}

#[test]
fn pacing_availability_consumer_reports_public_safe_bound() {
    let output = Command::new(env!("CARGO_BIN_EXE_aegis-measure"))
        .args([
            "poisson-pacing-availability",
            "--mean-interval-us",
            "1000",
            "--max-gap-us",
            "1000000",
            "--payload-bytes",
            "64",
            "--max-wire-bytes",
            "6600",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["max_frames_per_direction"], 100);
    assert_eq!(report["tail_budget"]["proposal_count"], 202);
    assert_eq!(report["tail_budget"]["availability_budget_ppm"], 1);
    assert_eq!(report["tail_budget"]["within_budget"], true);
    assert_eq!(report["tail_budget"]["refusing_grid_points"], 0);
}
