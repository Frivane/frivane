//! The Chrome QUIC ClientHello on a CPU without hardware AES (OpenWrt r8,
//! 13.12.2026). AWS-LC picks the GREASE ECH AEAD by CPU; the suites are pinned
//! AES-first, so without the AES-hardware override a CPU without AES (armv7
//! routers, older ARMv7 Android, aarch64 without crypto) declared ChaCha20
//! (0x0003) next to them, a pair Chrome never sends.

#![cfg(feature = "boring")]

mod support;

#[path = "../../aegis-client/src/no_aes_test_support.rs"]
mod no_aes;

use std::sync::Arc;

use aegis_quic_boring::config::ctx::Trust;
use aegis_quic_boring::session::client_config::ChromeQuicClientConfig;
use quinn_proto::crypto::ClientConfig;

#[test]
fn quic_hello_keeps_the_aes_pair_without_aes_hardware() {
    let name = no_aes::harness_name(
        module_path!(),
        "quic_hello_keeps_the_aes_pair_without_aes_hardware",
    );
    if !no_aes::rerun_without_aes(&name) {
        return;
    }
    let config = Arc::new(
        ChromeQuicClientConfig::new(vec![b"h3".to_vec()], Trust::System)
            .expect("build Chrome QUIC client config"),
    );
    let params = support::enrolled_client_parameters();
    let mut session = config
        .start_session(1, "relay.test", &params)
        .expect("start session");
    let mut hello = Vec::new();
    session.write_handshake(&mut hello);
    let (ciphers, aead) = no_aes::ciphers_and_ech_aead(&hello);
    assert_eq!(aead, Some(0x0001), "GREASE ECH AEAD without hardware AES");
    assert_eq!(
        ciphers,
        [0x1301, 0x1302, 0x1303],
        "QUIC suites without hardware AES"
    );
}
