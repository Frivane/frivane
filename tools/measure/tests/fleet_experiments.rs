use std::process::Command;

#[test]
fn fleet_experiments_separates_prediction_observation_and_installed() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input.json");
    let output = dir.path().join("report.json");
    std::fs::write(&input, r#"{"source":"synthetic","seed":7,"rounds":96,"change_round":48,"recovery_run":3,"cancel_every":13}"#).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_aegis-measure"))
        .args(["fleet-experiments", "--input-json"])
        .arg(&input)
        .arg("--output-json")
        .arg(&output)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
    assert_eq!(report["installed_acceptance"], false);
    assert_eq!(report["source"], "synthetic");
    assert_eq!(report["scenario"]["change_round"], 48);
    assert_eq!(report["albert_scope"], "synthetic_declared_finite_graphs");
    assert_eq!(
        report["cascade"][0]["anchor_event_scope"],
        "model_admission_only"
    );
    assert_eq!(report["policies"].as_array().unwrap().len(), 3);
    assert_eq!(
        report["cascade"][0]["model_survivors"],
        serde_json::json!([0])
    );
    assert_eq!(
        report["cascade"][0]["listener_responses"],
        serde_json::json!([true, false, true])
    );
    assert_eq!(report["cascade"][0]["anchor_lost"], true);
    assert_eq!(report["cascade"][1]["anchor_restored"], true);
    let text = report.to_string();
    for forbidden in ["127.0.0.1", "localhost", "regret", "secret", "target_host"] {
        assert!(!text.contains(forbidden));
    }
}

#[test]
fn fleet_experiments_refusal_does_not_echo_private_fields_or_values() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input.json");
    let output = dir.path().join("report.json");
    for contents in [
        r#"{"source":"synthetic","seed":7,"rounds":96,"change_round":48,"recovery_run":3,"cancel_every":13,"private-address-secret":true}"#,
        r#"{"source":"private-address-secret","seed":7,"rounds":96,"change_round":48,"recovery_run":3,"cancel_every":13}"#,
        r#"{"source":"installed","seed":7,"rounds":96,"change_round":48,"recovery_run":3,"cancel_every":13}"#,
    ] {
        std::fs::write(&input, contents).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_aegis-measure"))
            .args(["fleet-experiments", "--input-json"])
            .arg(&input)
            .arg("--output-json")
            .arg(&output)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains("private-address-secret"));
        assert!(!output.exists());
    }
}
