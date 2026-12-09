//! The opt-in forms of the Firefox-family AWS-LC patches A1-A3 and their
//! refusal of invalid arguments (the connection is then unchanged).

use super::hello::{
    first_hello, hello_retry_request, AEGIS_SSL_set_delegated_credential_schemes,
    AEGIS_SSL_set_ech_grease_params, AEGIS_SSL_set_extension_order, Client, Endpoint, Hello,
};
use aws_lc_sys as ssl;
use std::collections::BTreeSet;

const UPSTREAM_ECH_PAYLOADS: [usize; 4] = [144, 176, 208, 240];
pub(super) const FIREFOX_DC_SCHEMES: [u16; 4] = [0x0403, 0x0503, 0x0603, 0x0203];
/// Firefox 160 TCP order (`aegis-family-firefox/profiles/firefox-160.0.toml`).
pub(super) const FIREFOX_TCP_ORDER: [u16; 17] = [
    0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x0022, 0x0012, 0x0033, 0x002b,
    0x000d, 0x002d, 0x001c, 0x001b, 0xfe0d,
];

fn client() -> Client {
    Client {
        ech_grease: true,
        sni: Some("relay.test"),
        groups: Some("X25519MLKEM768:X25519:P-256:P-384"),
        ..Client::default()
    }
}

/// A1, Firefox form (1, 240): every payload 240 bytes, the AEAD one random
/// bit per hello. Missing one of two AEADs in 64 draws: 2^-63.
#[test]
fn a1_firefox_form_fixes_the_payload_and_draws_the_aead() {
    let mut aeads = BTreeSet::new();
    for _ in 0..64 {
        let hello = first_hello(&client(), |s| {
            // SAFETY: a live SSL.
            assert_eq!(unsafe { AEGIS_SSL_set_ech_grease_params(s, 1, 240) }, 1);
        });
        let (aead, payload) = hello.ech();
        assert_eq!(payload, 240);
        aeads.insert(aead);
    }
    assert_eq!(aeads, BTreeSet::from([0x0001, 0x0003]));
}

#[test]
fn a1_invalid_arguments_are_refused_and_change_nothing() {
    // SAFETY: a null SSL is refused before any dereference.
    assert_eq!(
        unsafe { AEGIS_SSL_set_ech_grease_params(std::ptr::null_mut(), 0, 0) },
        0
    );
    for (mode, length) in [(2, 0), (-1, 0), (0, 16), (0, 16_385), (1, 1)] {
        let hello = first_hello(&client(), |s| {
            // SAFETY: a live SSL.
            let set = unsafe { AEGIS_SSL_set_ech_grease_params(s, mode, length) };
            assert_eq!(set, 0, "({mode}, {length})");
        });
        let (_, payload) = hello.ech();
        assert!(UPSTREAM_ECH_PAYLOADS.contains(&payload));
    }
}

/// A2: the four Firefox schemes in order, only for a TLS 1.3 capable client.
#[test]
fn a2_schemes_are_written_in_order_for_tls13_only() {
    let set = |s: *mut ssl::SSL| {
        // SAFETY: a live SSL and a four-entry buffer.
        let set = unsafe {
            AEGIS_SSL_set_delegated_credential_schemes(s, FIREFOX_DC_SCHEMES.as_ptr(), 4)
        };
        assert_eq!(set, 1);
    };
    let hello = first_hello(&client(), set);
    assert_eq!(
        hello.body(0x0022),
        Some(&[0x00, 0x08, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x02, 0x03][..])
    );
    let tls12 = Client {
        max_tls12: true,
        ech_grease: false,
        ..client()
    };
    assert_eq!(first_hello(&tls12, set).body(0x0022), None);
}

#[test]
fn a2_invalid_arguments_are_refused_and_change_nothing() {
    let seventeen = [0x0403_u16; 17];
    let hello = first_hello(&client(), |s| {
        // SAFETY: a live SSL; the buffers outlive the calls.
        unsafe {
            assert_eq!(
                AEGIS_SSL_set_delegated_credential_schemes(s, seventeen.as_ptr(), 17),
                0
            );
            assert_eq!(
                AEGIS_SSL_set_delegated_credential_schemes(s, std::ptr::null(), 2),
                0
            );
        }
    });
    assert_eq!(hello.body(0x0022), None);
}

/// A3 mode 1: the listed types come first, in template order, even with
/// permutation on; unlisted ones follow.
#[test]
fn a3_fixed_template_overrides_permutation() {
    let permuted = Client {
        permute: true,
        ..client()
    };
    let mut orders = BTreeSet::new();
    for _ in 0..16 {
        let hello = first_hello(&permuted, |s| {
            // SAFETY: a live SSL and buffers that outlive the calls.
            unsafe {
                assert_eq!(
                    AEGIS_SSL_set_extension_order(s, 1, FIREFOX_TCP_ORDER.as_ptr(), 17),
                    1
                );
                assert_eq!(
                    AEGIS_SSL_set_delegated_credential_schemes(s, FIREFOX_DC_SCHEMES.as_ptr(), 4),
                    1
                );
            }
        });
        let types = hello.types();
        let listed: Vec<u16> = types
            .iter()
            .copied()
            .filter(|kind| FIREFOX_TCP_ORDER.contains(kind))
            .collect();
        let expected: Vec<u16> = FIREFOX_TCP_ORDER
            .iter()
            .copied()
            .filter(|kind| types.contains(kind))
            .collect();
        assert_eq!(listed, expected);
        assert!(listed.contains(&0x0022) && listed.contains(&0xfe0d));
        assert_eq!(types[..listed.len()], listed[..], "listed types lead");
        orders.insert(types);
    }
    assert_eq!(orders.len(), 1, "one constant order: {orders:x?}");
}

fn tail_order(s: *mut ssl::SSL) {
    let tail = [0x002b_u16, 0xfe0d];
    // SAFETY: a live SSL and a two-entry buffer.
    assert_eq!(
        unsafe { AEGIS_SSL_set_extension_order(s, 2, tail.as_ptr(), 2) },
        1
    );
}

/// A3 mode 2: everything else shuffled per hello, the tail constant and
/// last, as Firefox QUIC ends with `0x0039, 0xfe0d`.
#[test]
fn a3_shuffle_with_fixed_tail() {
    let mut heads = BTreeSet::new();
    let mut sets = BTreeSet::new();
    for _ in 0..32 {
        let types = first_hello(&client(), tail_order).types();
        assert_eq!(types[types.len() - 2..], [0x002b, 0xfe0d]);
        let head = types[..types.len() - 2].to_vec();
        let mut sorted = head.clone();
        sorted.sort_unstable();
        sets.insert(sorted);
        heads.insert(head);
    }
    assert_eq!(sets.len(), 1);
    assert!(heads.len() > 16, "the head is shuffled: {}", heads.len());
}

/// A3: the order is drawn once, so the hello after a HelloRetryRequest
/// repeats it.
#[test]
fn a3_hello_retry_repeats_the_order() {
    for _ in 0..8 {
        let endpoint = Endpoint::client(&client(), tail_order);
        let first = endpoint.step();
        let hello = Hello::find(&first.output).unwrap();
        endpoint.feed(&hello_retry_request(&hello, 0x0018));
        let second = endpoint.step();
        assert_eq!(second.result, Ok(false));
        let retried = Hello::find(&second.output).expect("second ClientHello");
        assert_eq!(retried.types(), hello.types());
    }
}

#[test]
fn a3_invalid_arguments_are_refused_and_change_nothing() {
    let upstream = first_hello(&client(), |_| {}).types();
    let duplicate = [0x0000_u16, 0x0000];
    let many: Vec<u16> = (1..=33).collect();
    let hello = first_hello(&client(), |s| {
        // SAFETY: a live SSL; the buffers outlive the calls.
        unsafe {
            assert_eq!(
                AEGIS_SSL_set_extension_order(s, 1, duplicate.as_ptr(), 2),
                0
            );
            assert_eq!(
                AEGIS_SSL_set_extension_order(s, 3, duplicate.as_ptr(), 1),
                0
            );
            assert_eq!(AEGIS_SSL_set_extension_order(s, 1, many.as_ptr(), 33), 0);
            assert_eq!(AEGIS_SSL_set_extension_order(s, 1, std::ptr::null(), 2), 0);
            assert_eq!(
                AEGIS_SSL_set_extension_order(s, 1, duplicate.as_ptr(), 0),
                0
            );
            assert_eq!(
                AEGIS_SSL_set_extension_order(s, 0, duplicate.as_ptr(), 1),
                0
            );
        }
    });
    assert_eq!(hello.types(), upstream);
}
