use super::*;
use aegis_browser_profile::{parse_profile, FamilyRules, Transport};
use std::ptr::NonNull;

struct Endpoint {
    session: NonNull<ssl::SSL>,
    context: NonNull<ssl::SSL_CTX>,
}
impl Endpoint {
    fn new() -> Self {
        ssl::init();
        // SAFETY: fresh context and session, retained by this owner.
        unsafe {
            let context = NonNull::new(ssl::SSL_CTX_new(ssl::TLS_method())).unwrap();
            let session = NonNull::new(ssl::SSL_new(context.as_ptr())).unwrap();
            ssl::SSL_set_connect_state(session.as_ptr());
            Self { session, context }
        }
    }
    fn session(&mut self) -> &mut ssl::SSL {
        // SAFETY: exclusive borrow of this owner's live session.
        unsafe { self.session.as_mut() }
    }
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        // SAFETY: both references were allocated by this owner, SSL first.
        unsafe {
            ssl::SSL_free(self.session.as_ptr());
            ssl::SSL_CTX_free(self.context.as_ptr());
        }
    }
}

#[test]
fn safe_api_accepts_measured_tcp_and_quic_options() {
    let profile = parse_profile(crate::FIREFOX_160_TOML).unwrap();
    for transport in [Transport::Tcp, Transport::Quic] {
        let plan = crate::FirefoxRules::tls_plan(&profile, transport);
        for sni in [false, true] {
            apply_family_options(Endpoint::new().session(), &plan, sni).unwrap();
        }
    }
}

#[test]
fn safe_api_refuses_invalid_plan_before_ffi() {
    let profile = parse_profile(crate::FIREFOX_160_TOML).unwrap();
    let mut plan = crate::FirefoxRules::tls_plan(&profile, Transport::Tcp);
    plan.hello.key_shares.clear();
    assert!(apply_family_options(Endpoint::new().session(), &plan, true).is_err());
}

#[test]
fn setters_refuse_null_and_out_of_bounds_arguments() {
    let mut endpoint = Endpoint::new();
    let s = endpoint.session();
    let ids = [29, 4588, 23, 24];
    // SAFETY: invalid pointers are null, which the setters explicitly reject;
    // count-overflow cases return before reading the provided live slice.
    unsafe {
        assert_eq!(
            AEGIS_SSL_set_ech_grease_params(std::ptr::null_mut(), 1, 240),
            0
        );
        for len in [1, 16, 16385, usize::MAX] {
            assert_eq!(AEGIS_SSL_set_ech_grease_params(s, 1, len), 0);
        }
        assert_eq!(AEGIS_SSL_set_ech_grease_params(s, 2, 240), 0);
        for len in [17, 16384] {
            assert_eq!(AEGIS_SSL_set_ech_grease_params(s, 1, len), 1);
        }
        assert_eq!(
            AEGIS_SSL_set_delegated_credential_schemes(s, std::ptr::null(), 1),
            0
        );
        assert_eq!(
            AEGIS_SSL_set_delegated_credential_schemes(s, ids.as_ptr(), usize::MAX),
            0
        );
        assert_eq!(AEGIS_SSL_set_extension_order(s, 3, ids.as_ptr(), 1), 0);
        assert_eq!(
            AEGIS_SSL_set_extension_order(s, 1, ids.as_ptr(), usize::MAX),
            0
        );
        assert_eq!(AEGIS_SSL_set_key_share_groups(s, ids.as_ptr(), 4, 1), 0);
        assert_eq!(AEGIS_SSL_set_key_share_groups(s, std::ptr::null(), 1, 0), 0);
        assert_eq!(AEGIS_SSL_set_key_share_groups(s, ids.as_ptr(), 0, 1), 0);
        assert_eq!(AEGIS_SSL_set_extension_order(s, 0, std::ptr::null(), 0), 1);
        assert_eq!(AEGIS_SSL_set_key_share_groups(s, std::ptr::null(), 0, 0), 1);
    }
}

impl Endpoint {
    fn hello(&mut self) -> Vec<u8> {
        // SAFETY: fresh BIOs are transferred exactly once to the live SSL;
        // output remains live until Endpoint is dropped, and the buffer is writable.
        unsafe {
            let input = ssl::BIO_new(ssl::BIO_s_mem());
            let output = ssl::BIO_new(ssl::BIO_s_mem());
            assert!(!input.is_null() && !output.is_null());
            ssl::SSL_set_bio(self.session.as_ptr(), input, output);
            let rc = ssl::SSL_do_handshake(self.session.as_ptr());
            assert_eq!(ssl::SSL_get_error(self.session.as_ptr(), rc), 2);
            let mut bytes = vec![0; ssl::BIO_pending(output)];
            let len = ssl::BIO_read(output, bytes.as_mut_ptr().cast(), bytes.len() as c_int);
            assert_eq!(len as usize, bytes.len());
            bytes
        }
    }
}

fn extension(record: &[u8], id: u16) -> Option<&[u8]> {
    let body = &record[9..]; // record and handshake headers
    let mut at = 34;
    at += 1 + usize::from(body[at]);
    at += 2 + usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
    at += 1 + usize::from(body[at]);
    at += 2;
    while at < body.len() {
        let kind = u16::from_be_bytes([body[at], body[at + 1]]);
        let len = usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
        at += 4;
        if kind == id {
            return Some(&body[at..at + len]);
        }
        at += len;
    }
    None
}

#[test]
fn record_size_limit_is_emitted_by_stack() {
    for limit in [64u16, 16384, 16385] {
        let mut endpoint = Endpoint::new();
        set_record_size_limit(endpoint.session(), limit).unwrap();
        assert_eq!(
            extension(&endpoint.hello(), 28),
            Some(limit.to_be_bytes().as_slice())
        );
    }
    assert!(extension(&Endpoint::new().hello(), 28).is_none());
}

#[test]
fn record_size_limit_rejects_invalid_and_late_configuration() {
    let mut endpoint = Endpoint::new();
    for limit in [1, 63, 16386, u16::MAX] {
        assert!(set_record_size_limit(endpoint.session(), limit).is_err());
    }
    set_record_size_limit(endpoint.session(), 16385).unwrap();
    endpoint.hello();
    assert!(set_record_size_limit(endpoint.session(), 64).is_err());
}

#[test]
fn setter_slice_boundaries_are_inclusive() {
    let mut endpoint = Endpoint::new();
    let s = endpoint.session();
    let schemes = [0x0403; 17];
    let order: [u16; 33] = std::array::from_fn(|i| i as u16);
    // SAFETY: the SSL is exclusively borrowed and all slices cover the
    // requested length; null SSL and null arrays are explicit refusal cases.
    unsafe {
        assert_eq!(
            AEGIS_SSL_set_delegated_credential_schemes(s, schemes.as_ptr(), 16),
            1
        );
        assert_eq!(
            AEGIS_SSL_set_delegated_credential_schemes(s, schemes.as_ptr(), 17),
            0
        );
        assert_eq!(
            AEGIS_SSL_set_delegated_credential_schemes(s, std::ptr::null(), 0),
            1
        );
        assert_eq!(AEGIS_SSL_set_extension_order(s, 1, order.as_ptr(), 32), 1);
        assert_eq!(AEGIS_SSL_set_extension_order(s, 1, order.as_ptr(), 33), 0);
        assert_eq!(AEGIS_SSL_set_extension_order(s, 1, order.as_ptr(), 0), 0);
        assert_eq!(AEGIS_SSL_set_extension_order(s, 1, [1, 1].as_ptr(), 2), 0);
        assert_eq!(
            AEGIS_SSL_set_key_share_groups(s, [29, 29].as_ptr(), 2, 0),
            0
        );
        assert_eq!(
            AEGIS_SSL_set_key_share_groups(s, [u16::MAX].as_ptr(), 1, 0),
            0
        );
        assert_eq!(AEGIS_SSL_set_ech_grease_params(s, 0, 0), 1);
        assert_eq!(
            AEGIS_SSL_set_delegated_credential_schemes(std::ptr::null_mut(), schemes.as_ptr(), 16),
            0
        );
        assert_eq!(
            AEGIS_SSL_set_extension_order(std::ptr::null_mut(), 1, order.as_ptr(), 32),
            0
        );
        assert_eq!(
            AEGIS_SSL_set_key_share_groups(std::ptr::null_mut(), [29].as_ptr(), 1, 0),
            0
        );
    }
}
