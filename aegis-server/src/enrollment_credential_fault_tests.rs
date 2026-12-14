use super::*;
use anyhow::Context;

#[test]
fn empty_key_names_the_file_and_the_repair() {
    let path = Path::new("/etc/aegis-own/authority-key.pem");
    let text = CredentialFault::new(Credential::Key, path, b"").to_string();
    assert!(
        text.starts_with("invalid authority outer key: /etc/aegis-own/authority-key.pem is empty.")
    );
    assert!(text.contains("server-key.pem"));
    assert!(text.contains("the service stops"));
}

#[test]
fn damaged_certificate_asks_for_reinstall() {
    let path = Path::new("/etc/aegis-own/server.pem");
    let text = CredentialFault::new(Credential::Certificate, path, b"garbage").to_string();
    assert!(text.contains("is not a valid PEM file"));
    assert!(text.contains("aegis-provision remove"));
}

#[test]
fn found_through_added_context() {
    let fault = CredentialFault::new(Credential::Key, Path::new("/k"), b"\n");
    let error: anyhow::Result<()> = Err(anyhow::Error::new(fault));
    let error = error
        .context("authority startup validation worker failed")
        .unwrap_err();
    let found = CredentialFault::find(&error).expect("fault in chain");
    assert_eq!(found.credential, Credential::Key);
    assert!(found.empty);
    assert!(CredentialFault::find(&anyhow::anyhow!("bind failed")).is_none());
    assert_eq!(EXIT_CONFIG, 78);
}
