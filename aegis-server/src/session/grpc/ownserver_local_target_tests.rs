//! Dynamic enrollment and route grace must not bypass the local-target opt-in.
use super::*;
use std::time::Duration;

const NEW: &str = "/new.v1.Stream/Open";

async fn refuses_local_target(path: &str, routed: bool) {
    let (f, _) = super::ownserver_lifecycle::dynamic_fixture();
    let _watcher = f.server.start_registry_watcher().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let limiter = RateLimiter::new(10, 300, false);
    let mut ctx = context(&f, &limiter, "192.0.2.10:443");
    ctx.target_policy.profile = crate::config::TargetPolicyProfile::FullVpnEgress;
    assert!(!ctx.target_policy.allow_local_network);
    if routed {
        ctx.auth_keyring.enrolled_routes = Some(crate::own_server_routes::Runtime::for_test(
            NEW,
            secure_channel::GRPC_PATH,
            tokio::time::Instant::now() + Duration::from_secs(30),
        ));
    }
    let client = f.client.clone();
    let result = exchange_with_watchdog_on_path(
        ctx,
        None,
        Duration::from_secs(5),
        path,
        None,
        GrpcIo::new,
        move |carrier| async move {
            // Successful device TLS, then an explicit Open denial: neither an
            // expired alias nor authentication failure can satisfy this test.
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
            assert_eq!(inner.read_u8().await.unwrap(), 1);
        },
    )
    .await;
    assert!(result.is_err());
    crate::target_policy::tests::assert_no_tcp_dial(&listener).await;
}

#[tokio::test]
async fn ownserver_rotation2_h2_alias_denies_local_target_without_opt_in() {
    refuses_local_target(secure_channel::GRPC_PATH, true).await;
}

#[tokio::test]
async fn ownserver_rotation2_h2_primary_denies_local_target_without_opt_in() {
    refuses_local_target(NEW, true).await;
}

#[tokio::test]
async fn ownserver_g05_dynamic_enrollment_denies_local_target_without_opt_in() {
    refuses_local_target(secure_channel::GRPC_PATH, false).await;
}
