//! A4 with one and two listed shares, and the TLS 1.2 fallback after three
//! shares were generated (review 167, remarks 2 and 7).

use super::hello::{
    exchange, first_hello, handshake, AEGIS_SSL_set_key_share_groups, Client, Endpoint, Hello,
    Server,
};
use aws_lc_sys as ssl;

const X25519: u16 = 0x001d;
const X25519_MLKEM768: u16 = 0x11ec;
const P256: u16 = 0x0017;
const TLS1_2_VERSION: i32 = 0x0303;

fn client() -> Client {
    Client {
        sni: Some("relay.test"),
        groups: Some("X25519MLKEM768:X25519:P-256:P-384"),
        ..Client::default()
    }
}

fn set_list(list: &'static [u16], share_x25519: i32) -> impl FnOnce(*mut ssl::SSL) {
    move |s| {
        // SAFETY: a live SSL and a 'static list.
        let set =
            unsafe { AEGIS_SSL_set_key_share_groups(s, list.as_ptr(), list.len(), share_x25519) };
        assert_eq!(set, 1);
    }
}

fn groups(hello: &Hello) -> Vec<u16> {
    hello.key_shares().iter().map(|(group, _)| *group).collect()
}

/// One listed group: exactly that share, and a server on it completes
/// without a HelloRetryRequest.
#[test]
fn a4_one_listed_share() {
    const LIST: [u16; 1] = [P256];
    assert_eq!(groups(&first_hello(&client(), set_list(&LIST, 0))), LIST);
    let outcome = handshake(&client(), set_list(&LIST, 0), "P-256").unwrap();
    assert_eq!(outcome.group, P256);
    assert!(!outcome.hello_retry);
}

/// Two listed groups: both shares in order; a server on the second completes
/// directly, a server on an unlisted supported group retries with one share.
#[test]
fn a4_two_listed_shares() {
    const LIST: [u16; 2] = [X25519, P256];
    assert_eq!(groups(&first_hello(&client(), set_list(&LIST, 0))), LIST);
    let direct = handshake(&client(), set_list(&LIST, 0), "P-256").unwrap();
    assert_eq!(direct.group, P256);
    assert!(!direct.hello_retry);
    let retried = handshake(&client(), set_list(&LIST, 0), "X25519MLKEM768").unwrap();
    assert_eq!(retried.group, X25519_MLKEM768);
    assert!(retried.hello_retry);
    assert_eq!(groups(&retried.hellos[1]), [X25519_MLKEM768]);
}

/// The Firefox list, then a TLS 1.2 server: the client falls back and
/// completes (the third slot is cleared on that path, `handshake_client.cc`;
/// the clearing itself is not visible from outside the library).
#[test]
fn a4_tls12_fallback_after_three_shares_completes() {
    const LIST: [u16; 3] = [X25519_MLKEM768, X25519, P256];
    let client_end = Endpoint::client(&client(), set_list(&LIST, 1));
    let server = Endpoint::server_with(
        &Server {
            max_tls12: true,
            ..Server::new("X25519:P-256")
        },
        |_| {},
        |_| {},
    );
    let outcome = exchange(&client_end, &server);
    assert_eq!(outcome.client, Ok(()));
    assert_eq!(outcome.server, Ok(()));
    assert_eq!(groups(&outcome.hellos[0]), LIST, "three shares were sent");
    // SAFETY: a live SSL.
    assert_eq!(unsafe { ssl::SSL_version(client_end.ssl) }, TLS1_2_VERSION);
}
