#![cfg(unix)]
//! Public identity checks happen before the listener can expose a certificate.
use aegis_ech_server::{issue, Acceptor};

#[test]
fn public_identity_refuses_shared_names_wrong_name_and_mismatched_key() {
    let dir = tempfile::tempdir().unwrap();
    let inner = rcgen::generate_simple_self_signed(vec!["inner.private.test".into()]).unwrap();
    let cert = dir.path().join("inner.pem");
    let key = dir.path().join("inner.key");
    std::fs::write(&cert, inner.cert.pem()).unwrap();
    aegis_core::secret_file::write_private_new(&key, inner.key_pair.serialize_pem().as_bytes())
        .unwrap();
    let ring = dir.path().join("ech.json");
    issue(&ring, "cover.test").unwrap();
    let public_cert = dir.path().join("public.pem");
    let public_key = dir.path().join("public.key");
    for names in [
        vec!["cover.test".into(), "inner.private.test".into()],
        vec!["other.test".into()],
    ] {
        let public = rcgen::generate_simple_self_signed(names).unwrap();
        std::fs::write(&public_cert, public.cert.pem()).unwrap();
        std::fs::write(&public_key, public.key_pair.serialize_pem()).unwrap();
        std::fs::set_permissions(&public_key, private_permissions()).unwrap();
        assert!(
            Acceptor::new(&cert, &key, &public_cert, &public_key, &ring, "cover.test").is_err()
        );
    }
    let public = public_certificate();
    std::fs::write(&public_cert, public.cert.pem()).unwrap();
    std::fs::write(&public_key, inner.key_pair.serialize_pem()).unwrap();
    assert!(Acceptor::new(&cert, &key, &public_cert, &public_key, &ring, "cover.test").is_err());
    std::fs::write(&public_key, public.key_pair.serialize_pem()).unwrap();
    assert!(Acceptor::new(&cert, &key, &public_cert, &public_key, &ring, "cover.test").is_ok());
}

fn private_permissions() -> std::fs::Permissions {
    use std::os::unix::fs::PermissionsExt;
    std::fs::Permissions::from_mode(0o600)
}

fn public_certificate() -> rcgen::CertifiedKey {
    let mut params = rcgen::CertificateParams::new(vec!["cover.test".into()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    rcgen::CertifiedKey { cert, key_pair }
}
