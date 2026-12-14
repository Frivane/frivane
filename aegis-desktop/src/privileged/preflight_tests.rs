use super::{admitted, disabled_by_marker, verdict, Verdict, DISABLE_FIRST, REBOOT_AFTER_MARKER};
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

/// `cloud-init status --long --format json` on Ubuntu 24.04 after the
/// documented marker and one reboot (scripts/tests/fixtures/cloud-init-r21).
fn marker_status() -> Value {
    serde_json::from_str(include_str!(
        "../../../scripts/tests/fixtures/cloud-init-r21/noble-disabled-by-marker/status-long.json"
    ))
    .unwrap()
}

#[test]
fn documented_marker_boot_is_admitted_for_prepare_cloud() {
    // 0.3.52 refused this state, while prepare-cloud requires it: deadlock.
    assert!(disabled_by_marker(&marker_status(), 0));
    assert_eq!(verdict(&marker_status(), 0, true), Verdict::Admitted);
    assert!(!disabled_by_marker(&marker_status(), 2));
    for (field, wrong) in [
        ("status", json!("running")),
        ("extended_status", json!("degraded disabled")),
        ("boot_status_code", json!("disabled-by-kernel-command-line")),
        ("errors", json!(["error"])),
        ("recoverable_errors", json!({"WARNING":[]})),
    ] {
        let mut bad = marker_status();
        bad[field] = wrong;
        assert_ne!(verdict(&bad, 0, true), Verdict::Admitted, "{field}");
    }
}

#[test]
fn enabled_cloud_init_names_the_marker_step() {
    // 0.3.52 passed here, then prepare-cloud failed with a raw Errno 2.
    assert_eq!(
        verdict(&status(), 0, false),
        Verdict::Refused(DISABLE_FIRST)
    );
    assert!(DISABLE_FIRST.contains("/etc/cloud/cloud-init.disabled"));
    assert!(DISABLE_FIRST.contains("aegis-desktop --no-gui resume"));
}

#[test]
fn marker_without_reboot_asks_for_the_reboot() {
    assert_eq!(
        verdict(&status(), 0, true),
        Verdict::Refused(REBOOT_AFTER_MARKER)
    );
}

#[test]
fn disabled_status_without_the_marker_is_not_admitted() {
    assert_ne!(verdict(&marker_status(), 0, false), Verdict::Admitted);
    let mut running = status();
    running["status"] = json!("running");
    assert_ne!(verdict(&running, 0, true), Verdict::Admitted);
    assert_ne!(verdict(&running, 0, false), Verdict::Admitted);
}
