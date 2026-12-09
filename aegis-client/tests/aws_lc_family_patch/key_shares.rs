//! A4: the opt-in key-share list (Firefox: X25519MLKEM768, X25519, P-256 on
//! one X25519 key) and what each server choice leads to.
//!
//! | Server choice | Result |
//! |---|---|
//! | X25519MLKEM768, X25519 or P-256 in ServerHello | handshake on that share |
//! | another supported group (P-384, P-521) | HelloRetryRequest, one share of it |
//! | HelloRetryRequest naming an offered group | illegal_parameter, refused |
//! | a group outside supported_groups | illegal_parameter, refused (upstream) |
//!
//! Firefox 160 announces nothing it cannot use here: every group in its
//! supported_groups is one AWS-LC implements. ffdhe (ESR only) is deferred.

use super::hello::{
    first_hello, handshake, hello_retry_request, AEGIS_SSL_set_key_share_groups, Client, Endpoint,
    Hello, SSL_R_WRONG_CURVE,
};
use aws_lc_sys as ssl;
use std::collections::BTreeSet;
use std::ffi::c_int;

const X25519: u16 = 0x001d;
const X25519_MLKEM768: u16 = 0x11ec;
const P256: u16 = 0x0017;
const P384: u16 = 0x0018;
const P521: u16 = 0x0019;
const FIREFOX_SHARES: [u16; 3] = [X25519_MLKEM768, X25519, P256];

fn firefox_client() -> Client {
    Client {
        sni: Some("relay.test"),
        groups: Some("X25519MLKEM768:X25519:P-256:P-384:P-521"),
        ..Client::default()
    }
}

fn set_shares(share_x25519: c_int) -> impl FnOnce(*mut ssl::SSL) {
    move |s| {
        // SAFETY: a live SSL and a three-entry buffer.
        let set =
            unsafe { AEGIS_SSL_set_key_share_groups(s, FIREFOX_SHARES.as_ptr(), 3, share_x25519) };
        assert_eq!(set, 1);
    }
}

fn groups(hello: &Hello) -> Vec<u16> {
    hello.key_shares().iter().map(|(group, _)| *group).collect()
}

/// The NSS form: three shares in order, the X25519 key equal to the X25519
/// half (the last 32 bytes) of the hybrid share, a fresh key per hello.
#[test]
fn a4_firefox_three_shares_carry_one_x25519_key() {
    let mut keys = BTreeSet::new();
    for _ in 0..8 {
        let hello = first_hello(&firefox_client(), set_shares(1));
        let shares = hello.key_shares();
        assert_eq!(groups(&hello), FIREFOX_SHARES);
        let lengths: Vec<usize> = shares.iter().map(|(_, key)| key.len()).collect();
        assert_eq!(lengths, [1184 + 32, 32, 65]);
        assert_eq!(
            &shares[0].1[1184..],
            shares[1].1.as_slice(),
            "one X25519 key"
        );
        assert_eq!(shares[2].1[0], 0x04, "uncompressed P-256 point");
        keys.insert(shares[1].1.clone());
    }
    assert_eq!(keys.len(), 8, "a fresh X25519 key per hello");
}

#[test]
fn a4_without_sharing_every_key_is_independent() {
    let hello = first_hello(&firefox_client(), set_shares(0));
    let shares = hello.key_shares();
    assert_eq!(groups(&hello), FIREFOX_SHARES);
    assert_ne!(&shares[0].1[1184..], shares[1].1.as_slice());
}

/// A server that accepts only one of the offered groups completes on that
/// share without a HelloRetryRequest; for the hybrid and X25519 this also
/// proves the shared key yields the right secret.
#[test]
fn a4_server_choosing_each_offered_group_completes() {
    let offered = [
        ("X25519MLKEM768", X25519_MLKEM768),
        ("X25519", X25519),
        ("P-256", P256),
    ];
    for (server, group) in offered {
        for share_x25519 in [1, 0] {
            let outcome = handshake(&firefox_client(), set_shares(share_x25519), server)
                .unwrap_or_else(|reasons| panic!("{server}: {reasons:?}"));
            assert_eq!(outcome.group, group, "{server}");
            assert!(!outcome.hello_retry, "{server}");
            assert_eq!(outcome.hellos.len(), 1);
            assert_eq!(groups(&outcome.hellos[0]), FIREFOX_SHARES);
        }
    }
}

/// A supported group without a share: one HelloRetryRequest, then one share
/// of exactly that group, then the handshake completes.
#[test]
fn a4_server_choosing_another_group_retries_with_its_single_share() {
    for (server, group) in [("P-384", P384), ("P-521", P521)] {
        let outcome = handshake(&firefox_client(), set_shares(1), server)
            .unwrap_or_else(|reasons| panic!("{server}: {reasons:?}"));
        assert_eq!(outcome.group, group);
        assert!(outcome.hello_retry);
        assert_eq!(outcome.hellos.len(), 2);
        assert_eq!(groups(&outcome.hellos[1]), [group]);
    }
}

/// RFC 8446 §4.1.4: a HelloRetryRequest may not name a group the client
/// already sent a share for. The third (P-256) slot is the A4 addition.
#[test]
fn a4_retry_naming_an_offered_group_is_refused() {
    for group in FIREFOX_SHARES {
        let endpoint = Endpoint::client(&firefox_client(), set_shares(1));
        let first = endpoint.step();
        let hello = Hello::find(&first.output).unwrap();
        endpoint.feed(&hello_retry_request(&hello, group));
        let refused = endpoint.step();
        let reasons = refused.result.expect_err("refused");
        assert!(
            reasons.contains(&SSL_R_WRONG_CURVE),
            "{group:#06x}: {reasons:?}"
        );
        // A compatibility CCS may precede the single plaintext fatal alert.
        let output = refused.output.as_slice();
        let output = output
            .strip_prefix(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01])
            .unwrap_or(output);
        assert_eq!(output.len(), 7, "{group:#06x}: {output:02x?}");
        assert_eq!((output[0], output[1]), (0x15, 0x03));
        assert_eq!(output[3..], [0x00, 0x02, 0x02, 47]);
    }
}

/// A listed group outside supported_groups: nothing is sent.
#[test]
fn a4_group_outside_supported_groups_fails_before_sending() {
    let narrow = Client {
        groups: Some("X25519MLKEM768:X25519"),
        ..firefox_client()
    };
    let endpoint = Endpoint::client(&narrow, set_shares(1));
    let step = endpoint.step();
    let reasons = step.result.expect_err("refused");
    assert!(reasons.contains(&SSL_R_WRONG_CURVE), "{reasons:?}");
    assert!(step.output.is_empty(), "no ClientHello");
}

#[test]
fn a4_tls12_only_client_sends_no_key_share() {
    let tls12 = Client {
        max_tls12: true,
        ..firefox_client()
    };
    let hello = first_hello(&tls12, set_shares(1));
    assert_eq!(hello.body(0x0033), None);
}

#[test]
fn a4_invalid_arguments_are_refused_and_change_nothing() {
    let four = [X25519_MLKEM768, X25519, P256, P384];
    let duplicate = [X25519, X25519];
    let unknown = [0x9999_u16];
    let zero = [0_u16];
    let no_x25519 = [X25519_MLKEM768, P256];
    // SAFETY: a null SSL is refused before any dereference.
    assert_eq!(
        unsafe { AEGIS_SSL_set_key_share_groups(std::ptr::null_mut(), four.as_ptr(), 1, 0) },
        0
    );
    let hello = first_hello(&firefox_client(), |s| {
        // SAFETY: a live SSL; the buffers outlive the calls.
        unsafe {
            assert_eq!(AEGIS_SSL_set_key_share_groups(s, four.as_ptr(), 4, 0), 0);
            assert_eq!(
                AEGIS_SSL_set_key_share_groups(s, duplicate.as_ptr(), 2, 0),
                0
            );
            assert_eq!(AEGIS_SSL_set_key_share_groups(s, unknown.as_ptr(), 1, 0), 0);
            assert_eq!(AEGIS_SSL_set_key_share_groups(s, zero.as_ptr(), 1, 0), 0);
            assert_eq!(
                AEGIS_SSL_set_key_share_groups(s, no_x25519.as_ptr(), 2, 1),
                0
            );
            assert_eq!(AEGIS_SSL_set_key_share_groups(s, four.as_ptr(), 3, 2), 0);
            assert_eq!(AEGIS_SSL_set_key_share_groups(s, std::ptr::null(), 0, 1), 0);
            assert_eq!(AEGIS_SSL_set_key_share_groups(s, std::ptr::null(), 2, 0), 0);
        }
    });
    assert_eq!(
        groups(&hello),
        [X25519_MLKEM768, X25519],
        "upstream prediction"
    );
}
