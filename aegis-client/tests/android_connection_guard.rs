//! Startup failures must release the VPN even when the wall clock is wrong.
use aegis_client::android_connection_guard::{retry_allowed, ConnectionGuard};

#[test]
fn unconfirmed_startup_and_reconnect_have_a_finite_budget() {
    let mut guard = ConnectionGuard::default();
    assert!(!guard.unconfirmed());
    assert!(!guard.unconfirmed());
    assert!(guard.unconfirmed());
    assert!(guard.unconfirmed());
    guard.confirmed();
    assert!(!guard.unconfirmed());
    assert!(!guard.unconfirmed());
    assert!(guard.unconfirmed());
}

#[test]
fn exhausted_budget_stops_shell_retries_without_claiming_device_refusal() {
    let code = "connection_unconfirmed";
    assert!(!retry_allowed(code));
    assert!(aegis_client::device_certificate_status::DeviceRefusal::from_code(code).is_none());
    assert!(!retry_allowed("certificate_revoked"));
    assert!(retry_allowed("reconnecting"));
    let json = aegis_client::android_screen::render(&aegis_client::android_screen::Snapshot {
        code,
        enrolled: true,
        lan: true,
        running: false,
        renew: "idle",
        relay: "",
        transport: "quic",
        actual: "",
        language: "en",
        autostart: true,
        up_ms: 0,
        down_bps: 0,
        up_bps: 0,
        rtt_ms: None,
    });
    let view: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(view["phase"], "error");
    assert_eq!(view["running"], false);
    assert_eq!(view["retry_allowed"], false);
}
