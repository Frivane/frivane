use super::*;

#[test]
fn needs_password_always_invalidates_the_sudo_timestamp_without_an_argv_secret() {
    let secret = "fixture-only-password";
    let payload = br#"{"decision":"reuse"}"#;
    let prepared = privileged(
        SudoMode::NeedsPassword,
        "/private/install.py",
        &"ab".repeat(32),
        &["commit".into()],
        Some(secret),
        payload,
        false,
    )
    .unwrap();
    assert!(prepared
        .command
        .starts_with("'sudo' '-k' '-S' '-p' '' '--'"));
    assert!(!prepared.command.contains(secret));
    assert!(prepared.stdin.starts_with(secret.as_bytes()));
    assert!(prepared.stdin.ends_with(payload));
}
