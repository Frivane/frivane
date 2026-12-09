//! A2 announces delegated_credentials but cannot use one: a server that
//! answers with a delegated credential must be refused, never accepted on the
//! leaf key and never on the delegated key (review 167, remark 4 and
//! substitution 9). The server is AWS-LC with the TEST-ONLY fixture of
//! `tests/fixtures/aws-lc-family-dc/` (see its README for provenance).

use super::hello::{
    exchange, AEGIS_SSL_set_delegated_credential_schemes, Client, Endpoint, Server,
};
use aws_lc_sys as ssl;
use std::ffi::{c_int, c_long};

const LEAF_CERT: &[u8] = include_bytes!("../fixtures/aws-lc-family-dc/leaf-cert.der");
const LEAF_KEY: &[u8] = include_bytes!("../fixtures/aws-lc-family-dc/leaf-key.der");
const DC: &[u8] = include_bytes!("../fixtures/aws-lc-family-dc/dc.bin");
const DC_KEY: &[u8] = include_bytes!("../fixtures/aws-lc-family-dc/dc-key.der");

const SSL_R_UNEXPECTED_EXTENSION: c_int = 222;
const SSL_R_TLSV1_ALERT_UNSUPPORTED_EXTENSION: c_int = 1110;
/// Firefox 160: the first one is the fixture's dc_cert_verify_algorithm.
const FIREFOX_DC_SCHEMES: [u16; 4] = [0x0403, 0x0503, 0x0603, 0x0203];

/// A TLS 1.3 server on the fixture leaf that serves the fixture DC whenever
/// the client's delegated_credentials list names ecdsa_secp256r1_sha256.
fn dc_server() -> Endpoint {
    let spec = Server {
        identity: Some((LEAF_CERT, LEAF_KEY)),
        ..Server::new("X25519")
    };
    Endpoint::server_with(
        &spec,
        |_| {},
        |s| {
            // SAFETY: a live SSL; the DER and DC buffers are 'static, and
            // AWS-LC takes its own references to the key and the buffer.
            unsafe {
                let mut at = DC_KEY.as_ptr();
                let key =
                    ssl::d2i_AutoPrivateKey(std::ptr::null_mut(), &mut at, DC_KEY.len() as c_long);
                assert!(!key.is_null(), "fixture DC key");
                let raw = ssl::CRYPTO_BUFFER_new(DC.as_ptr(), DC.len(), std::ptr::null_mut());
                assert!(!raw.is_null(), "fixture DC buffer");
                let set = ssl::SSL_set1_delegated_credential(s, raw, key, std::ptr::null());
                ssl::CRYPTO_BUFFER_free(raw);
                ssl::EVP_PKEY_free(key);
                assert_eq!(set, 1, "the server accepts the fixture DC");
            }
        },
    )
}

fn client() -> Client {
    Client {
        sni: Some("relay.test"),
        groups: Some("X25519"),
        ..Client::default()
    }
}

fn set_schemes(schemes: &'static [u16]) -> impl FnOnce(*mut ssl::SSL) {
    move |s| {
        // SAFETY: a live SSL and a 'static list.
        let set = unsafe {
            AEGIS_SSL_set_delegated_credential_schemes(s, schemes.as_ptr(), schemes.len())
        };
        assert_eq!(set, 1);
    }
}

fn dc_used(endpoint: &Endpoint) -> bool {
    // SAFETY: a live SSL.
    unsafe { ssl::SSL_delegated_credential_used(endpoint.ssl) == 1 }
}

/// The Firefox list makes the server send its DC in the leaf
/// CertificateEntry; the client stops with unexpected_extension and sends
/// unsupported_extension, so neither key ever authenticates the server.
#[test]
fn a2_server_delegated_credential_is_refused() {
    let client_end = Endpoint::client(&client(), |s| {
        set_schemes(&FIREFOX_DC_SCHEMES)(s);
        // Keep both known CertificateEntry extensions allowed so mutation 9
        // reaches the unknown DC instead of the parser's debug precondition.
        // SAFETY: a live client SSL, before its first handshake.
        unsafe {
            ssl::SSL_enable_ocsp_stapling(s);
            ssl::SSL_enable_signed_cert_timestamps(s);
        }
    });
    let server = dc_server();
    let outcome = exchange(&client_end, &server);
    assert!(
        dc_used(&server),
        "the server did send its delegated credential"
    );
    let client_reasons = outcome.client.expect_err("the client refuses");
    assert!(
        client_reasons.contains(&SSL_R_UNEXPECTED_EXTENSION),
        "{client_reasons:?}"
    );
    let server_reasons = outcome.server.expect_err("the server is told");
    assert!(
        server_reasons.contains(&SSL_R_TLSV1_ALERT_UNSUPPORTED_EXTENSION),
        "{server_reasons:?}"
    );
    let hello = &outcome.hellos[0];
    assert!(
        hello.body(0x0022).is_some(),
        "delegated_credentials offered"
    );
}

/// Control: without the A2 list the same server keeps its DC and the
/// handshake completes on the leaf key, so the refusal above is the DC.
#[test]
fn a2_without_schemes_the_server_keeps_its_credential() {
    let client_end = Endpoint::client(&client(), |_| {});
    let server = dc_server();
    let outcome = exchange(&client_end, &server);
    assert_eq!(outcome.client, Ok(()));
    assert_eq!(outcome.server, Ok(()));
    assert!(!dc_used(&server));
    assert!(outcome.hellos[0].body(0x0022).is_none());
}

/// Control: a list that does not name the DC's scheme is not answered with
/// the DC either (AWS-LC matches dc_cert_verify_algorithm).
#[test]
fn a2_schemes_without_the_dc_algorithm_complete_on_the_leaf() {
    let client_end = Endpoint::client(&client(), set_schemes(&[0x0503, 0x0603]));
    let server = dc_server();
    let outcome = exchange(&client_end, &server);
    assert_eq!(outcome.client, Ok(()));
    assert_eq!(outcome.server, Ok(()));
    assert!(!dc_used(&server));
}
