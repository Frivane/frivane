use super::*;
use std::fs;

mod custody;

fn private_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    // Match Store::open's service-private state directory, not tempfile's
    // 0777-and-umask default (usually 0755 on both macOS and Linux).
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

const BOOT: &str = "11111111-1111-4111-8111-111111111111";
const NEW: &str = "/new.v1.Stream/Open";

fn plan(days: u8) -> Plan {
    Plan {
        schema: "aegis.own-server.route-grace.v1".into(),
        primary: NEW.into(),
        alias: aegis_core::secure_channel::GRPC_PATH.into(),
        activated_at: 1000,
        grace_days: days,
        old_credential_not_after: 1000 + 90 * 86400,
        transition_not_after: 1000 + 40 * 86400,
        activation_boot_id: BOOT.into(),
        activation_boot_secs: 500,
    }
}

fn sample(elapsed: u64) -> clock::Sample {
    clock::Sample {
        wall: 1000 + elapsed,
        boot_secs: 500 + elapsed,
        boot_id: BOOT.into(),
    }
}

fn settings(dir: &std::path::Path) -> Settings {
    Settings {
        plan_file: dir.join("plan.json"),
        state_file: dir.join("runtime.json"),
        predecessor_path: aegis_core::secure_channel::GRPC_PATH.into(),
    }
}

fn publish(settings: &Settings, plan: &Plan) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(&settings.plan_file, serde_json::to_vec(plan).unwrap()).unwrap();
    fs::set_permissions(&settings.plan_file, fs::Permissions::from_mode(0o644)).unwrap();
}

fn tick(store: &mut store::Store, at: Instant, elapsed: u64) -> View {
    store
        .tick_with_clock(at, unsafe { libc::geteuid() }, || Ok(sample(elapsed)))
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn ownserver_rotation2_routes_new_primary_one_alias_and_live_cutoff() {
    let dir = private_dir();
    let config = settings(dir.path());
    let mut capped = plan(14);
    capped.old_credential_not_after = 1000 + 86400 + 2;
    publish(&config, &capped);
    let mut store = store::Store::open(&config).unwrap();
    let origin = Instant::now();
    let view = tick(&mut store, origin, 0);
    let (sender, _) = watch::channel(view);
    let runtime = Runtime { view: sender };
    assert!(runtime.admit(NEW).unwrap().is_none());
    let lease = runtime
        .admit(aegis_core::secure_channel::GRPC_PATH)
        .unwrap()
        .unwrap();
    assert_eq!(lease.deadline(), origin + Duration::from_secs(2));
    assert!(runtime.admit("/third.v1.Stream/Open").is_err());
    let waiting = tokio::spawn(async move { lease.expired().await });
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(waiting.await.unwrap().kind() == io::ErrorKind::PermissionDenied);
    assert_eq!(Instant::now(), origin + Duration::from_secs(2));
    runtime
        .view
        .send_replace(tick(&mut store, Instant::now(), 2));
    assert!(runtime
        .admit(aegis_core::secure_channel::GRPC_PATH)
        .is_err());
    assert!(runtime.admit(NEW).unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn ownserver_rotation2_routes_stale_owner_closes_live_alias_without_io() {
    let dir = private_dir();
    let config = settings(dir.path());
    publish(&config, &plan(14));
    let mut store = store::Store::open(&config).unwrap();
    let (view, _) = watch::channel(tick(&mut store, Instant::now(), 0));
    let runtime = Runtime { view };
    let lease = runtime
        .admit(aegis_core::secure_channel::GRPC_PATH)
        .unwrap()
        .unwrap();
    tokio::time::advance(STALE).await;
    assert_eq!(
        lease.expired().await.kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(runtime
        .admit(aegis_core::secure_channel::GRPC_PATH)
        .is_err());
}

#[tokio::test(start_paused = true)]
async fn ownserver_rotation2_routes_cutoff_and_unclean_restart_are_durable() {
    let dir = private_dir();
    let config = settings(dir.path());
    publish(&config, &plan(14));
    let mut store = store::Store::open(&config).unwrap();
    assert!(tick(&mut store, Instant::now(), 0).alias.is_some());
    // A failed sample occurs only after the in-flight fence is durable.
    assert!(store
        .tick_with_clock(Instant::now(), unsafe { libc::geteuid() }, || Err(
            io::Error::other("injected sample failure")
        ))
        .is_err());
    drop(store);
    let mut store = store::Store::open(&config).unwrap();
    assert!(tick(&mut store, Instant::now(), 1).alias.is_none());
    drop(store);
    let mut store = store::Store::open(&config).unwrap();
    assert!(tick(&mut store, Instant::now(), 2).alias.is_none());
    // New root plan bytes must not restart the old deadline/generation.
    publish(&config, &plan(30));
    assert!(store
        .tick_with_clock(Instant::now(), unsafe { libc::geteuid() }, || Ok(sample(3)))
        .is_err());
}

#[tokio::test(start_paused = true)]
async fn ownserver_rotation2_routes_boot_change_or_clock_rollback_never_rearms_alias() {
    for new_boot in [false, true] {
        let dir = private_dir();
        let config = settings(dir.path());
        publish(&config, &plan(14));
        let mut store = store::Store::open(&config).unwrap();
        tick(&mut store, Instant::now(), 10);
        let mut now = sample(11);
        if new_boot {
            now.boot_id = "22222222-2222-4222-8222-222222222222".into();
        } else {
            now.wall = 1009;
        }
        let view = store
            .tick_with_clock(Instant::now(), unsafe { libc::geteuid() }, || Ok(now))
            .unwrap();
        assert!(view.alias.is_none());
        drop(store);
        let mut store = store::Store::open(&config).unwrap();
        assert!(tick(&mut store, Instant::now(), 12).alias.is_none());
    }
}

#[test]
fn ownserver_rotation2_routes_default_fourteen_max_thirty_and_credential_safety() {
    let mut encoded = serde_json::to_value(plan(30)).unwrap();
    encoded.as_object_mut().unwrap().remove("grace_days");
    let decoded: Plan = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded.grace_days, 14);
    assert!(plan(0).model().is_err());
    assert!(plan(31).model().is_err());
    let mut invalid = plan(14);
    invalid.old_credential_not_after = 1000 + 86400;
    assert!(invalid.model().is_err());
}

#[tokio::test(start_paused = true)]
async fn ownserver_rotation2_routes_clean_restart_does_not_restart_grace_duration() {
    let dir = private_dir();
    let config = settings(dir.path());
    publish(&config, &plan(14));
    let origin = Instant::now();
    let mut store = store::Store::open(&config).unwrap();
    let deadline = tick(&mut store, origin, 0).deadline;
    drop(store);
    tokio::time::advance(Duration::from_secs(100)).await;
    let mut store = store::Store::open(&config).unwrap();
    assert_eq!(tick(&mut store, Instant::now(), 100).deadline, deadline);
    tokio::time::advance(Duration::from_secs(14 * 86400 - 100)).await;
    assert!(tick(&mut store, Instant::now(), 14 * 86400).alias.is_none());
    drop(store);
    let mut store = store::Store::open(&config).unwrap();
    assert!(tick(&mut store, Instant::now(), 1).alias.is_none());
}

#[test]
fn ownserver_rotation2_routes_refuse_alternate_ingress_and_shared_auth() {
    let mut cfg:crate::config::ServerConfig=serde_json::from_value(serde_json::json!({
        "listen":"127.0.0.1:443","cert":"/etc/aegis-own/server.pem","key":"/test/key","fallback":"close",
        "transport":{"quic_required":false,"inner_tls":{"cert":"/test/cert","key":"/test/key",
            "client_ca":"/test/ca","device_registry":"/test/registry.json"},
            "own_server_routes":{"plan_file":PLAN_FILE,"state_file":STATE_FILE}}
    })).unwrap();
    assert!(validate_scope(&cfg).is_ok());
    cfg.transport.inner_tls.as_mut().unwrap().device_registry = None;
    assert!(validate_scope(&cfg).is_err());
    cfg.transport.inner_tls.as_mut().unwrap().device_registry = Some("/test/registry.json".into());
    cfg.auth_token = "test-only".into();
    assert!(validate_scope(&cfg).is_err());
    cfg.auth_token.clear();
    cfg.transport.quic_listen = Some("0.0.0.0:443".into());
    assert!(validate_scope(&cfg).is_err());
    cfg.transport.quic_listen = None;
    cfg.transport.secure_websocket_path = Some("/secure".into());
    assert!(validate_scope(&cfg).is_err());
}

#[test]
fn ownserver_rotation2_epoch_fence_refuses_config_drop_and_legacy_update() {
    let mut cfg: crate::config::ServerConfig = serde_json::from_value(serde_json::json!({
        "listen":"127.0.0.1:443","cert":"/etc/aegis-own/server.pem","key":"/test/key"
    }))
    .unwrap();
    assert!(fallback_guard(&cfg, || Ok(true)).is_err());
    assert!(fallback_guard(&cfg, || Ok(false)).is_ok());
    assert!(fallback_guard(&cfg, || Err(io::Error::from(
        io::ErrorKind::PermissionDenied
    )))
    .is_err());
    cfg.cert = "/other/cert.pem".into();
    assert!(fallback_guard(&cfg, || panic!(
        "unrelated config must not probe product state"
    ))
    .is_ok());
    assert!(legacy_update_guard(std::path::Path::new("/var/lib/aegis-own"), || Ok(true)).is_err());
    assert!(legacy_update_guard(std::path::Path::new("/var/lib/aegis-own"), || Ok(false)).is_ok());
    assert!(
        legacy_update_guard(std::path::Path::new("/unrelated"), || panic!(
            "unrelated update"
        ))
        .is_ok()
    );
}

#[test]
fn ownserver_rotation2_scope_refuses_h_static_mount_and_enrollment_without_weakening_defaults() {
    let mut cfg: crate::config::ServerConfig = serde_json::from_value(serde_json::json!({
        "listen":"127.0.0.1:443","cert":"/etc/aegis-own/server.pem","key":"/test/key","fallback":"close",
        "transport":{"quic_required":false,"inner_tls":{"cert":"/test/cert","key":"/test/key",
            "client_ca":"/test/ca","device_registry":"/test/registry.json"},
            "own_server_routes":{"plan_file":PLAN_FILE,"state_file":STATE_FILE}}
    })).unwrap();
    assert!(
        validate_scope(&cfg).is_ok(),
        "ordinary L scope must stay valid"
    );
    cfg.transport.secure_grpc_path = Some("/fixture_static_traffic_mount".into());
    let error = validate_scope(&cfg).unwrap_err().to_string();
    assert!(error.contains("route grace cannot combine static"));
    cfg.transport.secure_grpc_path = None;
    cfg.transport.own_enrollment = Some(serde_json::from_value(serde_json::json!({
        "path":"/fixture_enrollment_mount","authority":"192.0.2.1",
        "upstream":{"authority_address":"127.0.0.1:9445","server_name":"192.0.2.1","ca":"/test/ca"}
    })).unwrap());
    let error = validate_scope(&cfg).unwrap_err().to_string();
    assert!(error.contains("route grace cannot combine static"));
    cfg.transport.secure_grpc_path = Some("/fixture_static_traffic_mount".into());
    assert!(
        validate_scope(&cfg).is_err(),
        "both H fields must also refuse"
    );
    cfg.transport.own_server_routes = None;
    cfg.transport.disable_legacy_paths = true;
    assert!(
        fallback_guard(&cfg, || Ok(false)).is_ok(),
        "H-only without a prior grace epoch"
    );
    // Avoid probing actual product epoch paths: this is now an unrelated
    // namespace. H's own validators still run in ServerConfig at startup.
    cfg.cert = "/test/unrelated-cert.pem".into();
    assert!(
        validate_scope(&cfg).is_ok(),
        "H-only must not be prohibited by L scope"
    );
}
