use super::admitted;
use serde_json::{json, Value};

fn status() -> Value {
    let mut value = json!({"status":"done", "stage":null, "errors":[], "extended_status":"done", "recoverable_errors":{}});
    for name in ["init-local", "init", "modules-config", "modules-final"] {
        value[name] = json!({"finished":1.0,"errors":[],"recoverable_errors":{}});
    }
    value
}

#[test]
fn cloud_status_requires_every_documented_condition() {
    let good = status();
    assert!(admitted(&good, 0));
    assert!(!admitted(&good, 2));
    for (field, wrong) in [
        ("status", json!("running")),
        ("stage", json!("init")),
        ("errors", json!(["error"])),
        ("extended_status", json!("degraded done")),
        ("recoverable_errors", json!({"WARNING":[]})),
    ] {
        let mut bad = good.clone();
        bad[field] = wrong;
        assert!(!admitted(&bad, 0), "{field}");
    }
    for stage in ["init-local", "init", "modules-config", "modules-final"] {
        for (field, wrong) in [
            ("finished", json!(null)),
            ("errors", json!(["error"])),
            ("recoverable_errors", json!({"CRITICAL":[]})),
        ] {
            let mut bad = good.clone();
            bad[stage][field] = wrong;
            assert!(!admitted(&bad, 0), "{stage}/{field}");
        }
    }
}

#[test]
fn only_deprecation_is_accepted_for_exit_two() {
    let mut value = status();
    value["extended_status"] = json!("degraded done");
    value["recoverable_errors"] = json!({"DEPRECATED":["old spelling"]});
    assert!(admitted(&value, 2));
    assert!(!admitted(&value, 0));
    value["recoverable_errors"]["WARNING"] = json!([]);
    assert!(!admitted(&value, 2));
}
