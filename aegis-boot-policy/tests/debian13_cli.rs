use clap::Parser;
#[path = "../../aegis-client/src/profile_debian13.rs"]
mod adapter;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: adapter::Args,
}

#[test]
fn actual_client_adapter_matches_the_single_crate_entrypoint() {
    let cli = Cli::try_parse_from(["profile", "version"]).unwrap();
    assert_eq!(adapter::arguments(&cli.args).unwrap(), ["version"]);
    adapter::run(&cli.args).unwrap();
    let cli = Cli::try_parse_from([
        "profile",
        "verify-archive",
        "--gate",
        "/gate",
        "--gate-sha256",
        "digest",
        "--before",
        "/before",
        "--image",
        "/image",
        "--kernel",
        "kernel",
        "--generation",
        "generation",
    ])
    .unwrap();
    assert_eq!(
        adapter::arguments(&cli.args).unwrap(),
        [
            "verify-archive",
            "--gate",
            "/gate",
            "--gate-sha256",
            "digest",
            "--before",
            "/before",
            "--image",
            "/image",
            "--kernel",
            "kernel",
            "--generation",
            "generation"
        ]
    );
    for arguments in [
        vec!["profile", "inspect"],
        vec!["profile", "collect", "--root", "/"],
        vec!["profile", "prepare-archive", "--facts", "/facts"],
    ] {
        assert!(Cli::try_parse_from(arguments).is_err());
    }
}

#[test]
fn standalone_reports_protocol_and_returns_typed_nonroot_refusal() {
    let executable = env!("CARGO_BIN_EXE_aegis-debian13");
    let output = std::process::Command::new(executable)
        .arg("version")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"aegis-debian13-qualification-v2\n");
    let output = std::process::Command::new(executable)
        .arg("--version")
        .output()
        .unwrap();
    assert!(output.status.success());
    let field = |value: Option<&'static str>| value.unwrap_or("unknown");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!(
            "aegis-debian13 {} (git {}, built {}, target {}, features {}, cargo-lock {})\n",
            env!("CARGO_PKG_VERSION"),
            field(option_env!("AEGIS_BUILD_GIT_SHA")),
            field(option_env!("AEGIS_BUILD_TIMESTAMP")),
            field(option_env!("AEGIS_BUILD_TARGET")),
            field(option_env!("AEGIS_BUILD_FEATURES")),
            field(option_env!("AEGIS_CARGO_LOCK_SHA256")),
        )
    );
    let output = std::process::Command::new(executable)
        .args(["--version", "--root"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(64));
    let output = std::process::Command::new(executable)
        .arg("--root")
        .arg("/")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(64));
    let diagnostic: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic["code"], "arguments");
    if unsafe { libc::geteuid() } != 0 {
        let output = std::process::Command::new(executable)
            .args(["collect", "--gate", "/missing", "--gate-sha256", "bad"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(78));
        let diagnostic: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(diagnostic["code"], "root_required");
    }
}
