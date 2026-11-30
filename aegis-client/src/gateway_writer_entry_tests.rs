//! F32 source admission contracts; no PID1, root or network calls in tests.
#[test]
fn f32_identity_unit_uses_the_rust_writer_instead_of_closed_only_controller() {
    let unit = include_str!("../../packaging/systemd/aegis-auto-gateway-identity.service");
    assert!(unit.contains("ExecStart=/usr/local/bin/aegis-client device gateway-renew\n"));
    assert!(!unit.contains("python3"));
    assert!(unit.contains("ProtectSystem=strict\n"));
}

#[test]
fn f32_live_authority_owns_a_periodic_non_enabled_identity_timer() {
    let unit = include_str!("../../packaging/systemd/aegis-auto-gateway-authority.service");
    assert!(unit.contains("Wants=aegis-auto-gateway-identity.timer\n"));
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../packaging/systemd/aegis-auto-gateway-identity.timer");
    let timer = std::fs::read_to_string(path)
        .expect("live gateway must schedule its separate identity writer");
    assert!(timer.contains("OnUnitInactiveSec=60s\n"));
    assert!(timer.contains("PartOf=aegis-auto-gateway-authority.service\n"));
    assert!(!timer.contains("WantedBy=timers.target"));
}
