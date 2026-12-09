//! Explicit first enablement and migration use the same private CLI boundary.
mod common;
use std::{fs, path::Path, process::Command};

fn show(path: &Path, initialize: bool) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_aegis-client"));
    command.args(["socks-credentials", "--config"]).arg(path);
    if initialize {
        command.arg("--initialize");
    }
    command.output().unwrap()
}

#[test]
fn first_enable_selects_free_loopback_port_and_persists_private_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client.toml");
    common::write_private_file(&path, "# keep this comment\nmode='direct'\n").unwrap();
    let initialized = show(&path, true);
    assert!(initialized.status.success(), "{:?}", initialized.stderr);
    let saved = fs::read(&path).unwrap();
    let cfg: aegis_core::Settings = toml::from_str(std::str::from_utf8(&saved).unwrap()).unwrap();
    assert_eq!(cfg.socks.listen.ip().to_string(), "127.0.0.1");
    assert_ne!(cfg.socks.listen.port(), 0);
    assert_ne!(cfg.socks.listen.port(), 1080);
    let _free = std::net::TcpListener::bind(cfg.socks.listen).unwrap();
    assert_eq!(cfg.socks.auth_token.as_ref().unwrap().len(), 64);
    assert!(std::str::from_utf8(&saved)
        .unwrap()
        .contains("# keep this comment"));
    let shown = show(&path, false);
    assert!(shown.status.success());
    assert_eq!(initialized.stdout, shown.stdout);
    assert!(String::from_utf8(shown.stdout)
        .unwrap()
        .contains(&cfg.socks.listen.to_string()));
    assert!(show(&path, true).status.success());
    assert_eq!(fs::read(&path).unwrap(), saved);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn legacy_port_requires_explicit_migration_and_is_preserved() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client.toml");
    let original = "mode='direct'\n[socks]\nlisten='127.0.0.1:19080' # chosen port\n";
    common::write_private_file(&path, original).unwrap();
    let refused = show(&path, false);
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--initialize"));
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
    assert!(show(&path, true).status.success());
    let updated = fs::read_to_string(&path).unwrap();
    let cfg: aegis_core::Settings = toml::from_str(&updated).unwrap();
    assert_eq!(cfg.socks.listen.port(), 19080);
    assert!(cfg.socks.auth_token.is_some());
    assert!(updated.contains("# chosen port"));
}

#[cfg(unix)]
#[test]
fn initialization_refuses_symlinks_and_public_files_without_modification() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client.toml");
    let original = "mode='direct'\n";
    common::write_private_file(&path, original).unwrap();
    let link = dir.path().join("link.toml");
    symlink(&path, &link).unwrap();
    assert!(!show(&link, true).status.success());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!show(&path, true).status.success());
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
}

#[test]
fn existing_file_auth_is_preserved_and_inline_conflicts_never_rotate() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client.toml");
    let record = dir.path().join("socks-auth.json");
    let auth = aegis_core::local_socks_auth::LocalSocksAuth::provision(&record).unwrap();
    let original = format!(
        "mode='direct'\n[socks]\nlisten='127.0.0.1:19080'\nauth_file='{}'\n",
        record.display()
    );
    common::write_private_file(&path, &original).unwrap();
    let record_bytes = fs::read(&record).unwrap();
    let output = show(&path, true);
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .contains(auth.password()));
    assert_eq!(fs::read(&record).unwrap(), record_bytes);
    let saved = fs::read(&path).unwrap();
    assert!(show(&path, true).status.success());
    assert_eq!(fs::read(&path).unwrap(), saved);
    let invalid = original + "auth_token='conflict'\n";
    common::write_private_file(&path, &invalid).unwrap();
    assert!(!show(&path, true).status.success());
    assert_eq!(fs::read_to_string(&path).unwrap(), invalid);
    assert_eq!(fs::read(&record).unwrap(), record_bytes);
}
