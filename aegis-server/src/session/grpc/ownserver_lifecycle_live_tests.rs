//! Real H2/device-TLS forwarding closed by the product owner cancellation path.
use super::*;
use crate::enrollment_store::{Issuer, IssuerConfig};
use secure_channel::registry::{DeviceRecord, DeviceRegistry};
use std::time::Duration;

pub(super) fn dynamic_fixture() -> (Fixture, std::path::PathBuf) {
    let mut f = fixture(true);
    let path = f._dir.path().join("own-registry.json");
    let now = secure_channel::registry::unix_now().unwrap();
    let mut registry = DeviceRegistry::new(now, 900).unwrap();
    registry.devices.push(DeviceRecord {
        device_id: "device-a".into(),
        certificate_sha256: f.server_settings.allowed_client_sha256[0].clone(),
        not_after_unix_secs: now + 600,
        revoked: false,
    });
    secure_channel::registry::publish_snapshot(&path, &registry).unwrap();
    f.server_settings.allowed_client_sha256.clear();
    f.server_settings.device_registry = Some(path.clone());
    f.server_settings.idle_timeout_ms = 10000;
    f.server = Server::load(&f.server_settings).unwrap();
    (f, path)
}

fn cancellation_config(f: &Fixture, registry: std::path::PathBuf) -> IssuerConfig {
    IssuerConfig {
        registry,
        ca_cert: f._dir.path().join("ca.pem"),
        ca_key: f._dir.path().join("ca.key"),
        profile_sha256: "ab".repeat(32),
        predecessor_ca_cert: None,
        ca_transition: None,
        profile_transition: None,
        receipt_namespace: None,
        lifetime_secs: 2592000,
        max_receipts: 16,
        max_receipt_bytes_total: 1024 * 1024,
        receipt_grace_secs: 3600,
    }
}

async fn target() -> (u16, Driver<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = Driver(tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut ping = [0; 4];
        stream.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"ping");
        stream.write_all(b"pong").await.unwrap();
        let mut remaining = Vec::new();
        stream.read_to_end(&mut remaining).await.unwrap();
        assert!(remaining.is_empty());
    }));
    (port, task)
}

async fn observed_generation(server: &Server, generation: u64) {
    loop {
        if server.registry_status().is_ok_and(|status| {
            status.generation >= generation && status.effective_valid_for_ms > 0
        }) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn cancel_live<S: tokio::io::AsyncRead + Unpin>(
    inner: &mut S,
    server: &Server,
    config: IssuerConfig,
    owner: std::sync::Arc<tempfile::TempDir>,
) {
    let outcome = tokio::task::spawn_blocking(move || {
        let _owner = owner;
        let issuer = Issuer::open_cancellation(&config).unwrap();
        crate::own_server::revoke_issuer(&issuer, &"cd".repeat(32), "device-a")
    })
    .await
    .unwrap()
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        observed_generation(server, outcome.registry_generation).await;
        assert!(inner.read_u8().await.is_err());
    })
    .await
    .expect("fresh published cancellation must close the existing stream");
}

#[tokio::test]
async fn ownserver_g05_owner_revocation_interrupts_live_forwarding_within_bound() {
    let (f, registry) = dynamic_fixture();
    let _watcher = f.server.start_registry_watcher().unwrap();
    let issuer_config = cancellation_config(&f, registry);
    let (port, _target) = target().await;
    let limiter = RateLimiter::new(10, 300, false);
    let mut ctx = context(&f, &limiter, "192.0.2.10:443");
    ctx.target_policy.profile = crate::config::TargetPolicyProfile::FullVpnEgress;
    ctx.target_policy.allow_local_network = true;
    let client = f.client.clone();
    let server = f.server.clone();
    let owner = f._dir.clone();
    let error = exchange_with_watchdog(ctx, None, Duration::from_secs(10), |carrier| async move {
        let mut inner = client_with_shaping(client, carrier, false).await;
        secure_channel::write_open(
            &mut inner,
            &secure_channel::OpenRequest {
                version: 1,
                transport: secure_channel::Transport::Tcp,
                host: "127.0.0.1".into(),
                port,
            },
        )
        .await
        .unwrap();
        assert_eq!(inner.read_u8().await.unwrap(), 0);
        inner.write_all(b"ping").await.unwrap();
        inner.flush().await.unwrap();
        let mut pong = [0; 4];
        inner.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
        cancel_live(&mut inner, &server, issuer_config, owner).await;
    })
    .await
    .unwrap_err();
    assert!(
        matches!(
            error
                .downcast_ref::<std::io::Error>()
                .and_then(secure_channel::AuthenticationFailure::from_io),
            Some(secure_channel::AuthenticationFailure::DeviceNotAllowed)
        ),
        "{error:#}"
    );
    let client = f.client.clone();
    assert!(
        exchange(context(&f, &limiter, "192.0.2.10:443"), None, |carrier| {
            await_rejection(client, carrier)
        })
        .await
        .is_err()
    );
}
