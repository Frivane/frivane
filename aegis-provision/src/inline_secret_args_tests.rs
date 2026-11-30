use super::*;

#[test]
fn inline_forms_refuse_but_file_stdin_and_public_auth_kind_survive() {
    for name in [
        "--password",
        "--passphrase",
        "--auth-token",
        "--socks-password",
        "--token",
        "--bundle-url",
    ] {
        assert!(refuse([name.into(), "fixture-only".into()]));
        assert!(refuse([format!("{name}=fixture-only").into()]));
    }
    assert!(!refuse(
        [
            "--password-file",
            "opaque-path",
            "--passphrase-file",
            "opaque-path",
            "--password-stdin",
            "--invitation",
            "opaque-path",
            "--auth",
            "password"
        ]
        .map(Into::into)
    ));
}
