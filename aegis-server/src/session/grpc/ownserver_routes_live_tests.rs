//! Actual H2 dispatch + mTLS + target-policy forwarding, not a route-only mock.
use super::*;
use std::time::Duration;

const NEW: &str = "/new.v1.Stream/Open";

async fn target() -> (u16, Driver<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = Driver(tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut ping = [0; 4];
        stream.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"ping");
        stream.write_all(b"pong").await.unwrap();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    }));
    (port, task)
}

async fn open_echo(
    client: Client,
    carrier: GrpcIo<H2Stream>,
    port: u16,
) -> aegis_core::carrier_runtime::OwnedCarrier {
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
    inner
}

#[tokio::test]
async fn ownserver_rotation2_h2_alias_deadline_interrupts_established_tls_and_target() {
    let (mut f, _) = super::ownserver_lifecycle::dynamic_fixture();
    f.server_settings.idle_timeout_ms = 10000;
    f.server = Server::load(&f.server_settings).unwrap();
    let _watcher = f.server.start_registry_watcher().unwrap();
    let limiter = RateLimiter::new(10, 300, false);
    let mut ctx = context(&f, &limiter, "192.0.2.10:443");
    ctx.target_policy.profile = crate::config::TargetPolicyProfile::FullVpnEgress;
    ctx.target_policy.allow_local_network = true;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    ctx.auth_keyring.enrolled_routes = Some(crate::own_server_routes::Runtime::for_test(
        NEW,
        secure_channel::GRPC_PATH,
        deadline,
    ));
    let (port, mut target) = target().await;
    let client = f.client.clone();
    let result = exchange_with_watchdog(
        ctx,
        None,
        Duration::from_secs(6),
        move |carrier| async move {
            let mut inner = open_echo(client, carrier, port).await;
            assert!(inner.read_u8().await.is_err());
        },
    )
    .await;
    assert!(result.is_err());
    assert!(
        tokio::time::Instant::now() >= deadline,
        "not the ordinary idle timeout"
    );
    tokio::time::timeout(Duration::from_secs(2), &mut target.0)
        .await
        .expect("alias target closed")
        .unwrap();
    assert_eq!(f.server.established_sessions(), 0);
}

#[tokio::test]
async fn ownserver_rotation2_h2_primary_keeps_normal_mtls_and_target_gates() {
    let (f, _) = super::ownserver_lifecycle::dynamic_fixture();
    let _watcher = f.server.start_registry_watcher().unwrap();
    let limiter = RateLimiter::new(10, 300, false);
    let mut ctx = context(&f, &limiter, "192.0.2.10:443");
    ctx.target_policy.profile = crate::config::TargetPolicyProfile::FullVpnEgress;
    ctx.target_policy.allow_local_network = true;
    ctx.auth_keyring.enrolled_routes = Some(crate::own_server_routes::Runtime::for_test(
        NEW,
        secure_channel::GRPC_PATH,
        tokio::time::Instant::now(),
    ));
    let (port, mut target) = target().await;
    let client = f.client.clone();
    let result = exchange_with_watchdog_on_path(
        ctx,
        None,
        Duration::from_secs(5),
        NEW,
        None,
        GrpcIo::new,
        move |carrier| async move {
            let mut inner = open_echo(client, carrier, port).await;
            inner.shutdown().await.unwrap();
            // shutdown is only a write half-close. Dropping the whole carrier
            // abandons the unread H2 response and can enqueue CANCEL before
            // the server copy finishes; wait for the peer's clean EOF instead.
            let mut trailing = Vec::new();
            inner.read_to_end(&mut trailing).await.unwrap();
            assert!(trailing.is_empty());
        },
    )
    .await;
    assert!(result.is_ok(), "{result:?}");
    tokio::time::timeout(Duration::from_secs(2), &mut target.0)
        .await
        .expect("primary target closed")
        .unwrap();
}
