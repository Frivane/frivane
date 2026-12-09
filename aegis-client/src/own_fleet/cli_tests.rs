use super::*;

#[test]
fn a_discovery_envelope_cannot_install_its_own_trust_key() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("received.json");
    std::fs::write(&input, br#"{"manifest":{},"signature":"00"}"#).unwrap();
    assert!(run(FleetArgs {
        identity_dir: dir.path().to_owned(),
        command: Command::Install {
            trust_file: input.clone(),
            manifest: input,
            ca_file: Vec::new()
        },
    })
    .is_err());
    assert!(!dir.path().join(super::super::FILE).exists());
    assert!(!dir.path().join("own-fleet-trust.json").exists());
}

#[test]
fn a_file_update_never_creates_trust_for_a_legacy_device() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("received.json");
    std::fs::write(&input, b"{}").unwrap();
    assert!(run(FleetArgs {
        identity_dir: dir.path().to_owned(),
        command: Command::Update { manifest: input },
    })
    .is_err());
    assert!(!dir.path().join(super::super::FILE).exists());
}

#[test]
fn a_carried_envelope_cannot_bootstrap_legacy_trust() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("received.txt");
    std::fs::write(&input, b"-----BEGIN DATA PACKAGE-----\n").unwrap();
    assert!(run(FleetArgs {
        identity_dir: dir.path().to_owned(),
        command: Command::ImportEnvelope { input: Some(input) },
    })
    .is_err());
    assert!(!dir.path().join(super::super::FILE).exists());
    assert!(!dir.path().join("own-fleet-trust.json").exists());
}

#[test]
fn envelope_cli_accepts_a_file_or_explicit_or_default_stdin() {
    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        fleet: FleetArgs,
    }
    use clap::Parser;
    for tail in [
        vec![],
        vec!["--input", "-"],
        vec!["--input", "/tmp/received.txt"],
    ] {
        let mut args = vec![
            "client",
            "--identity-dir",
            "/tmp/identity",
            "import-envelope",
        ];
        args.extend(tail);
        assert!(matches!(
            Cli::try_parse_from(args).unwrap().fleet.command,
            Command::ImportEnvelope { .. }
        ));
    }
}
