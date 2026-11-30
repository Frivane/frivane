use super::*;

#[test]
fn f49_managed_password_does_not_relax_loopback_admission() {
    let mut cfg = crate::Settings::default().socks;
    cfg.listen = "0.0.0.0:1080".parse().unwrap();
    assert!(prepare(&mut cfg).is_err());
    assert!(cfg.auth_token.is_none());
    cfg.listen = "127.0.0.1:1080".parse().unwrap();
    cfg.require_loopback = false;
    assert!(prepare(&mut cfg).is_err());
    assert!(cfg.auth_token.is_none());
}

#[test]
fn f49_entropy_failure_refuses_without_creating_a_noauth_success() {
    struct Broken;
    impl RngCore for Broken {
        fn next_u32(&mut self) -> u32 {
            panic!("unexpected entropy API")
        }
        fn next_u64(&mut self) -> u64 {
            panic!("unexpected entropy API")
        }
        fn fill_bytes(&mut self, _: &mut [u8]) {
            panic!("unexpected entropy API")
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand::Error> {
            Err(rand::Error::new(io::Error::other(
                "injected entropy failure",
            )))
        }
    }
    let mut cfg = crate::Settings::default().socks;
    assert!(prepare_using(&mut cfg, &mut Broken).is_err());
    assert!(cfg.auth_token.is_none());
    assert!(cfg.auth_user.is_none());
}

#[test]
fn f49_managed_render_preserves_usable_existing_credentials_exactly() {
    let mut cfg = crate::Settings::default().socks;
    cfg.auth_user = Some("kept-user".into());
    cfg.auth_token = Some("kept-password".into());
    prepare(&mut cfg).unwrap();
    assert_eq!(cfg.auth_user.as_deref(), Some("kept-user"));
    assert_eq!(cfg.auth_token.as_deref(), Some("kept-password"));
}

#[test]
fn f49_generation_is_independent_and_refuses_invalid_policy_without_mutation() {
    let mut a = crate::Settings::default().socks;
    let mut b = a.clone();
    prepare(&mut a).unwrap();
    prepare(&mut b).unwrap();
    assert_ne!(a.auth_token, b.auth_token);
    assert_eq!(a.auth_token.as_ref().unwrap().len(), 64);
    for n in [0, 256] {
        let mut cfg = crate::Settings::default().socks;
        cfg.auth_token = Some("x".repeat(n));
        assert!(prepare(&mut cfg).is_err());
        assert_eq!(cfg.auth_token.as_ref().unwrap().len(), n);
    }
    let mut cfg = crate::Settings::default().socks;
    cfg.allowed_uids = vec![1];
    assert!(prepare(&mut cfg).is_err());
    assert!(cfg.auth_token.is_none());
}
