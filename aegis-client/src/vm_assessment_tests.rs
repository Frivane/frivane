use super::*;

#[tokio::test]
async fn vm_assessment_needs_no_client_config_or_identity() {
    let args = Args::parse_from([
        "aegis-client",
        "--config",
        "/fixture-no-client-config-or-identity/aegis.toml",
        "vm-assess",
    ]);
    let mut sessions = None;
    run_client_inner(args, None, &mut sessions).await.unwrap();
    assert!(sessions.is_none());
}
