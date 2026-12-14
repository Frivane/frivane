//! M0 reference test for the browser-profile move (browsers line, 2026-11-17).
//!
//! Pins the TCP ClientHello the enrolled Chrome connector emits, in the
//! canonical form of `chrome_157_canonical.rs` (GREASE masked in place,
//! per-connection secrets zeroed, the permuted middle extensions sorted), for
//! a DNS name and for an IP. The neighbouring tests compare the same form
//! with the live Chrome 157 captures; this one fixes the exact text so a move
//! commit cannot change any field without changing this golden file.
//!
//! `AEGIS_M0_BLESS=1` rewrites the golden text from the current code. Use it
//! only on the commit that introduces this file, never during a move.

use super::chrome_157_canonical::canonical_hello;
use super::{chrome, chrome_first_record, Server};

const GOLDEN: &str = include_str!("chrome_outer_tls_m0.golden.txt");
const GOLDEN_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/chrome_outer_tls_m0.golden.txt"
);

#[tokio::test]
async fn m0_chrome_157_tcp_clienthello_matches_the_golden_text() {
    let mut actual = String::new();
    for name in ["relay.test", "127.0.0.1"] {
        let server = Server::new(&[name]);
        let connector = chrome(server.roots());
        let first = canonical_hello(&chrome_first_record(&connector, name).await).fields;
        for _ in 0..8 {
            let again = canonical_hello(&chrome_first_record(&connector, name).await).fields;
            assert_eq!(again, first, "only per-connection values vary");
        }
        actual.push_str(&format!("dial {name}\n"));
        for (field, mut value) in first {
            // Stock AWS-LC picks the GREASE ECH AEAD by CPU (0x0001 with
            // hardware AES, 0x0003 without). The product pins 0x0001 with the
            // AES-hardware override; chrome_outer_tls_no_aes_tests.rs checks it.
            // Canonical hex: type(4) length(4) outer(2) kdf(4) aead(4).
            if field.ends_with("fe0d") {
                let aead = value[14..18].to_owned();
                assert!(matches!(aead.as_str(), "0001" | "0003"), "ECH AEAD {aead}");
                value.replace_range(14..18, "AEAD");
            }
            actual.push_str(&format!("{field} {value}\n"));
        }
    }
    if std::env::var_os("AEGIS_M0_BLESS").is_some() {
        std::fs::write(GOLDEN_PATH, &actual).expect("write M0 golden");
        return;
    }
    assert_eq!(actual, GOLDEN, "M0 Chrome TCP ClientHello golden changed");
}
