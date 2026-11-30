use std::process::Command;

#[test]
fn analytic_reference_residual_and_ensemble_scope_are_not_finite_graph_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("ensemble.json");
    std::fs::write(&input, r#"{"schema":"aegis_cascade_analytic_v1","ensemble":{"a":{"kind":"poisson","mean":3.0},"b":{"kind":"poisson","mean":3.0},"retained":1.0,"solver":{"tolerance":1e-11,"inner_iteration_cap":1024,"outer_iteration_cap":512}}}"#).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_aegis-transport-lab"))
        .arg("topology")
        .arg(input)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let r: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(r["scope"], "analytic_ensemble_limit");
    assert_eq!(r["finite_graph_simulated"], false);
    assert_eq!(r["internet_reachability_established"], false);
    assert_eq!(r["solution"]["converged"], true);
    // Independent ER reduction: S = p(1-exp(-aS))(1-exp(-bS)).
    // This does not repeat the nested generating-function solver.
    let mut reference: f64 = 1.0;
    for _ in 0..500 {
        reference = (1.0 - (-3.0 * reference).exp()).powi(2);
    }
    assert!(
        (r["solution"]["mutual_fraction_of_original"]
            .as_f64()
            .unwrap()
            - reference)
            .abs()
            < 1e-8
    );
    assert!(r["solution"]["residual_eq14"].as_f64().unwrap() <= 1e-11);
    assert_eq!(
        r["solution"]["root_selection"],
        "greatest_mutual_root_descending_from_p"
    );
    assert!(r["assumptions"].as_str().unwrap().contains("independent"));
    assert!(r.get("model_survivors").is_none());
    assert!(r.get("listener_responses").is_none());
}
