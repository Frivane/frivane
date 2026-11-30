use super::*;

#[tokio::test]
async fn own_server_disabled_legacy_mounts_all_answer_as_unknown_resources() {
    let relay = Relay::start(TransportConfig {
        secure_grpc_path: Some("/bQw24_hU9GN7rk-hn5sj".into()),
        disable_legacy_paths: true,
        ..Default::default()
    })
    .await;
    let (reference, _) = relay.h1(&plain_get("/unknown-resource")).await;
    let reference = normalize_date(&reference);
    for path in ENUMERABLE_WEBSOCKET {
        let (answer, elapsed) = relay.h1(&upgrade(path)).await;
        assert_eq!(normalize_date(&answer), reference);
        assert!(elapsed < ANSWER_BOUND);
    }
    let reference = relay.h2("POST", "/unknown-resource", false).await.unwrap();
    for path in ENUMERABLE_GRPC {
        let answer = relay.h2("POST", path, false).await.unwrap();
        assert_eq!(
            (answer.status, answer.headers, answer.body),
            (
                reference.status,
                reference.headers.clone(),
                reference.body.clone()
            )
        );
        assert!(answer.elapsed < ANSWER_BOUND);
    }
    relay.stop().await;
}
