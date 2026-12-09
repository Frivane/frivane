//! A3 together with real ECH, and the parts of the hello A3 does not own
//! (review 167, remarks 5 and 7, substitution 10). A real AWS-LC ECH server
//! rebuilds ClientHelloInner from `ech_outer_extensions` in outer order, so
//! an accepted ECH handshake proves the inner hello follows the outer A3
//! order; A2 is on as well, so its compressed extension is exercised too.

use super::hello::{
    exchange, first_hello, AEGIS_SSL_set_delegated_credential_schemes,
    AEGIS_SSL_set_extension_order, Client, Endpoint, Server,
};
use super::setters::{FIREFOX_DC_SCHEMES, FIREFOX_TCP_ORDER};
use aws_lc_sys as ssl;
use std::ffi::{c_int, CStr};

const GROUPS: &str = "X25519MLKEM768:X25519:P-256";
/// The padding extension follows every slot when AWS-LC pads a hello.
const PADDING: u16 = 0x0015;

fn is_grease(kind: u16) -> bool {
    kind & 0x0f0f == 0x0a0a && kind >> 8 == kind & 0xff
}

/// A server ECH key: the client's ECHConfigList and the server's keys.
fn ech_server_keys() -> (Vec<u8>, *mut ssl::SSL_ECH_KEYS) {
    const PUBLIC_NAME: &CStr = c"public.test";
    // SAFETY: fresh objects; each output pointer is checked and freed here,
    // the keys are handed to the caller, which installs and frees them.
    unsafe {
        let key = ssl::EVP_HPKE_KEY_new();
        assert_eq!(
            ssl::EVP_HPKE_KEY_generate(key, ssl::EVP_hpke_x25519_hkdf_sha256()),
            1
        );
        let (mut raw, mut length) = (std::ptr::null_mut(), 0);
        assert_eq!(
            ssl::SSL_marshal_ech_config(&mut raw, &mut length, 7, key, PUBLIC_NAME.as_ptr(), 64),
            1
        );
        let config = std::slice::from_raw_parts(raw, length).to_vec();
        let keys = ssl::SSL_ECH_KEYS_new();
        assert_eq!(ssl::SSL_ECH_KEYS_add(keys, 1, raw, length, key), 1);
        ssl::OPENSSL_free(raw.cast());
        ssl::EVP_HPKE_KEY_free(key);
        let mut list = (config.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&config);
        (list, keys)
    }
}

/// One real-ECH handshake with `order` set on the client; returns the outer
/// hello's types after both sides accepted ECH.
fn real_ech_types(order: impl FnOnce(*mut ssl::SSL)) -> Vec<u16> {
    let (list, keys) = ech_server_keys();
    let client = Client {
        sni: Some("relay.test"),
        groups: Some(GROUPS),
        ..Client::default()
    };
    let client = Endpoint::client(&client, |s| {
        // SAFETY: a live SSL and buffers that outlive the calls.
        unsafe {
            assert_eq!(
                ssl::SSL_set1_ech_config_list(s, list.as_ptr(), list.len()),
                1
            );
            assert_eq!(
                AEGIS_SSL_set_delegated_credential_schemes(s, FIREFOX_DC_SCHEMES.as_ptr(), 4),
                1
            );
        }
        order(s);
    });
    let server = Endpoint::server_with(
        &Server::new(GROUPS),
        |ctx| {
            // SAFETY: a live context; it takes its own reference to the keys.
            unsafe {
                assert_eq!(ssl::SSL_CTX_set1_ech_keys(ctx, keys), 1);
                ssl::SSL_ECH_KEYS_free(keys);
            }
        },
        |_| {},
    );
    let outcome = exchange(&client, &server);
    assert_eq!(outcome.client, Ok(()), "client");
    assert_eq!(outcome.server, Ok(()), "server");
    // SAFETY: live SSLs.
    let accepted: [c_int; 2] = unsafe {
        [
            ssl::SSL_ech_accepted(client.ssl),
            ssl::SSL_ech_accepted(server.ssl),
        ]
    };
    assert_eq!(accepted, [1, 1], "real ECH accepted on both sides");
    let outer = &outcome.hellos[0];
    assert!(outer.body(0xfe0d).is_some(), "outer ECH");
    outer.types()
}

/// The template types of `types` in wire order, without padding.
fn listed(types: &[u16], template: &[u16]) -> Vec<u16> {
    types
        .iter()
        .copied()
        .filter(|kind| template.contains(kind))
        .collect()
}

/// Mode 1, the Firefox TCP template, with real ECH: the outer hello leads
/// with the template and ECH is accepted (inner order = outer order).
#[test]
fn a3_template_with_real_ech_is_accepted() {
    for _ in 0..4 {
        let types = real_ech_types(|s| {
            // SAFETY: a live SSL and a 'static template.
            let set =
                unsafe { AEGIS_SSL_set_extension_order(s, 1, FIREFOX_TCP_ORDER.as_ptr(), 17) };
            assert_eq!(set, 1);
        });
        let template: Vec<u16> = FIREFOX_TCP_ORDER
            .iter()
            .copied()
            .filter(|kind| types.contains(kind))
            .collect();
        assert_eq!(listed(&types, &FIREFOX_TCP_ORDER), template);
        assert_eq!(types[..template.len()], template[..], "template leads");
        assert!(template.contains(&0x0022), "A2 in the template");
    }
}

/// Mode 2 with real ECH: shuffled head, constant tail, ECH accepted.
#[test]
fn a3_fixed_tail_with_real_ech_is_accepted() {
    let tail = [0x000d_u16, 0xfe0d];
    for _ in 0..8 {
        let types = real_ech_types(|s| {
            // SAFETY: a live SSL and a two-entry buffer.
            let set = unsafe { AEGIS_SSL_set_extension_order(s, 2, tail.as_ptr(), 2) };
            assert_eq!(set, 1);
        });
        let wire: Vec<u16> = types.into_iter().filter(|kind| *kind != PADDING).collect();
        assert_eq!(wire[wire.len() - 2..], tail);
    }
}

/// An incomplete template cannot switch an extension off: with one type the
/// hello does not even carry, the hello has exactly the upstream set,
/// including server_name, supported_versions and key_share.
#[test]
fn a3_incomplete_template_keeps_every_extension() {
    let client = Client {
        sni: Some("relay.test"),
        groups: Some(GROUPS),
        ..Client::default()
    };
    let mut upstream = first_hello(&client, |_| {}).types();
    let stray = [0x4a4b_u16];
    let mut ordered = first_hello(&client, |s| {
        // SAFETY: a live SSL and a one-entry buffer.
        let set = unsafe { AEGIS_SSL_set_extension_order(s, 1, stray.as_ptr(), 1) };
        assert_eq!(set, 1);
    })
    .types();
    for kind in [0x0000, 0x002b, 0x0033] {
        assert!(ordered.contains(&kind), "{kind:#06x} kept");
    }
    upstream.sort_unstable();
    ordered.sort_unstable();
    assert_eq!(ordered, upstream, "the same extensions as upstream");
}

/// Context GREASE stays outside the template (remark 5): both GREASE
/// extensions frame it, so a Firefox caller must turn GREASE off itself.
#[test]
fn a3_context_grease_frames_the_template() {
    let client = Client {
        grease: true,
        sni: Some("relay.test"),
        groups: Some(GROUPS),
        ..Client::default()
    };
    let types = first_hello(&client, |s| {
        // SAFETY: a live SSL and a 'static template.
        let set = unsafe { AEGIS_SSL_set_extension_order(s, 1, FIREFOX_TCP_ORDER.as_ptr(), 17) };
        assert_eq!(set, 1);
    })
    .types();
    let wire: Vec<u16> = types.into_iter().filter(|kind| *kind != PADDING).collect();
    assert!(is_grease(wire[0]), "{wire:04x?}");
    assert!(is_grease(wire[wire.len() - 1]), "{wire:04x?}");
    let inner = &wire[1..wire.len() - 1];
    assert!(!inner.iter().any(|kind| is_grease(*kind)));
    let template = listed(inner, &FIREFOX_TCP_ORDER);
    assert_eq!(
        inner[..template.len()],
        template[..],
        "template inside GREASE"
    );
}
