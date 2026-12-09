//! Inertness of the Firefox-family AWS-LC patches A1-A4: a connection that
//! never calls a setter, or calls its removal (upstream) form, sends the
//! upstream ClientHello. The Chrome 157 hello itself is pinned against the
//! literal captures by `chrome_outer_tls::tests` (see the patch document).

use super::hello::{
    first_hello, AEGIS_SSL_set_delegated_credential_schemes, AEGIS_SSL_set_ech_grease_params,
    AEGIS_SSL_set_extension_order, AEGIS_SSL_set_key_share_groups, Client, Hello,
};
use aws_lc_sys as ssl;
use std::collections::BTreeSet;

/// `32 * random_size(4, 7) + 16` (`setup_ech_grease`, AWS-LC 0.44).
const UPSTREAM_ECH_PAYLOADS: [usize; 4] = [144, 176, 208, 240];
const FIREFOX_DC_SCHEMES: [u16; 4] = [0x0403, 0x0503, 0x0603, 0x0203];
const X25519: u16 = 0x001d;
const X25519_MLKEM768: u16 = 0x11ec;
const P256: u16 = 0x0017;

fn no_setter(_: *mut ssl::SSL) {}

/// Every A1-A4 setter called with valid Firefox values and then with its
/// removal or upstream form.
fn set_then_restore(s: *mut ssl::SSL) {
    let order = [0x0000_u16, 0x0017, 0xff01];
    let groups = [X25519_MLKEM768, X25519, P256];
    // SAFETY: a live SSL and buffers that outlive each call.
    unsafe {
        assert_eq!(AEGIS_SSL_set_ech_grease_params(s, 1, 240), 1);
        assert_eq!(AEGIS_SSL_set_ech_grease_params(s, 0, 0), 1);
        assert_eq!(
            AEGIS_SSL_set_delegated_credential_schemes(s, FIREFOX_DC_SCHEMES.as_ptr(), 4),
            1
        );
        assert_eq!(
            AEGIS_SSL_set_delegated_credential_schemes(s, std::ptr::null(), 0),
            1
        );
        assert_eq!(AEGIS_SSL_set_extension_order(s, 1, order.as_ptr(), 3), 1);
        assert_eq!(AEGIS_SSL_set_extension_order(s, 0, std::ptr::null(), 0), 1);
        assert_eq!(AEGIS_SSL_set_key_share_groups(s, groups.as_ptr(), 3, 1), 1);
        assert_eq!(AEGIS_SSL_set_key_share_groups(s, std::ptr::null(), 0, 0), 1);
    }
}

/// A hello with the per-connection secrets taken out: extension types and
/// bodies in wire order, with key-share keys reduced to (group, length) and
/// ECH reduced to (KDF and AEAD, payload length class).
fn shape(hello: &Hello) -> Vec<(u16, Vec<u8>)> {
    hello
        .extensions
        .iter()
        .map(|(kind, body)| match kind {
            0x0033 => {
                let mut out = Vec::new();
                for (group, key) in hello.key_shares() {
                    out.extend(group.to_be_bytes());
                    out.extend((key.len() as u16).to_be_bytes());
                }
                (*kind, out)
            }
            0xfe0d => {
                let (_, payload) = hello.ech();
                assert!(UPSTREAM_ECH_PAYLOADS.contains(&payload), "ECH {payload}");
                (*kind, body[..5].to_vec())
            }
            _ => (*kind, body.clone()),
        })
        .collect()
}

fn deterministic_client() -> Client {
    Client {
        ech_grease: true,
        sni: Some("relay.test"),
        groups: Some("X25519MLKEM768:X25519:P-256:P-384"),
        ..Client::default()
    }
}

/// Without permutation and GREASE the upstream hello is deterministic up to
/// its secrets; the restored setters leave exactly that hello.
#[test]
fn restored_setters_leave_the_upstream_hello() {
    let client = deterministic_client();
    let upstream = shape(&first_hello(&client, no_setter));
    for _ in 0..8 {
        assert_eq!(shape(&first_hello(&client, no_setter)), upstream);
        assert_eq!(shape(&first_hello(&client, set_then_restore)), upstream);
    }
    let types: Vec<u16> = upstream.iter().map(|(kind, _)| *kind).collect();
    assert!(
        !types.contains(&0x0022),
        "no delegated_credentials upstream"
    );
    assert!(types.contains(&0xfe0d), "GREASE ECH is on in this client");
}

/// A1: AEAD by CPU support and four payload lengths, unchanged without the
/// setter and with its upstream form (0, 0). Missing one of four lengths in
/// 64 draws has probability below 1e-7.
#[test]
fn a1_ech_grease_keeps_the_upstream_aead_and_lengths() {
    let client = deterministic_client();
    for restore in [false, true] {
        let mut aeads = BTreeSet::new();
        let mut payloads = BTreeSet::new();
        for _ in 0..64 {
            let hello = if restore {
                first_hello(&client, set_then_restore)
            } else {
                first_hello(&client, no_setter)
            };
            let (aead, payload) = hello.ech();
            aeads.insert(aead);
            payloads.insert(payload);
        }
        assert_eq!(aeads.len(), 1, "one AEAD per process: {aeads:?}");
        assert!(aeads.is_subset(&BTreeSet::from([0x0001, 0x0003])));
        assert_eq!(payloads, BTreeSet::from(UPSTREAM_ECH_PAYLOADS));
    }
}

/// A3: with permutation on and no setter the built-ins are still permuted
/// per hello, over the same set, as in Chrome 157.
#[test]
fn a3_permutation_without_setter_is_upstream() {
    let client = Client {
        permute: true,
        ..deterministic_client()
    };
    let mut orders = BTreeSet::new();
    let mut sets = BTreeSet::new();
    for restore in [false, true] {
        for _ in 0..16 {
            let hello = if restore {
                first_hello(&client, set_then_restore)
            } else {
                first_hello(&client, no_setter)
            };
            // Upstream may append one zero-byte padding extension when the
            // last permuted extension is empty; it is not part of the shuffle.
            if let Some(padding) = hello.body(0x0015) {
                assert_eq!(padding, &[0]);
                assert_eq!(hello.types().last(), Some(&0x0015));
            }
            let types: Vec<u16> = hello
                .types()
                .into_iter()
                .filter(|id| *id != 0x0015)
                .collect();
            let mut sorted = types.clone();
            sorted.sort_unstable();
            sets.insert(sorted);
            orders.insert(types);
        }
    }
    assert_eq!(sets.len(), 1, "one extension set");
    assert!(
        orders.len() > 16,
        "orders are drawn per hello: {}",
        orders.len()
    );
}

/// A4: without the list, AWS-LC predicts two shares (the first group and the
/// first one of the other kind), each on its own key, as Chrome does (0 of
/// 22 Chrome hellos share the X25519 key).
#[test]
fn a4_upstream_two_shares_keep_independent_keys() {
    let client = Client {
        grease: true,
        ..deterministic_client()
    };
    for restore in [false, true] {
        for _ in 0..8 {
            let hello = if restore {
                first_hello(&client, set_then_restore)
            } else {
                first_hello(&client, no_setter)
            };
            let shares = hello.key_shares();
            let groups: Vec<u16> = shares.iter().map(|(group, _)| *group).collect();
            assert_eq!(groups.len(), 3, "GREASE, hybrid, X25519: {groups:x?}");
            assert_eq!(groups[1..], [X25519_MLKEM768, X25519]);
            let hybrid = &shares[1].1;
            assert_eq!(hybrid.len(), 1184 + 32);
            assert_ne!(&hybrid[1184..], shares[2].1.as_slice(), "independent keys");
        }
    }
}
