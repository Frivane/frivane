//! The shared outer connector on a CPU without hardware AES (OpenWrt r8,
//! 13.12.2026). Before the AES-hardware override the child declared GREASE ECH
//! AEAD 0x0003 next to the AES-first cipher list, a pair Chrome never sends.

use super::chrome_157_canonical::captures_for;
use super::{chrome, chrome_first_record, Server};

#[path = "no_aes_test_support.rs"]
mod no_aes;

#[tokio::test]
async fn outer_hello_keeps_the_aes_pair_without_aes_hardware() {
    let name = no_aes::harness_name(
        module_path!(),
        "outer_hello_keeps_the_aes_pair_without_aes_hardware",
    );
    if !no_aes::rerun_without_aes(&name) {
        return;
    }
    let server = Server::new(&["relay.test"]);
    let record = chrome_first_record(&chrome(server.roots()), "relay.test").await;
    let chrome = captures_for("relay.test").remove(0);
    let (ours, ours_aead) = no_aes::ciphers_and_ech_aead(&record);
    let (theirs, theirs_aead) = no_aes::ciphers_and_ech_aead(&chrome);
    assert_eq!(
        theirs_aead,
        Some(0x0001),
        "Chrome 157 capture GREASE ECH AEAD"
    );
    assert_eq!(
        ours_aead,
        Some(0x0001),
        "GREASE ECH AEAD without hardware AES"
    );
    assert_eq!(ours, theirs, "cipher list without hardware AES");
}
