//! # aegis-quic-boring
//!
//! Chrome-fingerprint QUIC crypto provider for [`quinn`], backed by
//! AWS-LC/BoringSSL. Split deliberately into small, single-responsibility
//! modules so the crypto primitives can be unit-tested in isolation and the
//! BoringSSL handshake driver can evolve without touching them:
//!
//! - [`crypto`] — the RFC 9001 key schedule (initial secrets, packet keys,
//!   header protection). Fingerprint-INVISIBLE and identical for every QUIC
//!   stack, so it uses a standard AEAD/HKDF backend and is verified against the
//!   RFC 9001 Appendix A test vectors. No BoringSSL needed to build or test it.
//! - [`config`] — the Chrome QUIC ClientHello configuration (the actual
//!   fingerprint). Mirrors the TCP `aws_lc.rs` backend: GREASE, permuted
//!   extensions, X25519MLKEM768, ALPS, over `SSL_set_quic_method`. (feature `boring`)
//! - [`session`] — the [`quinn_proto::crypto::Session`] state machine that
//!   drives the BoringSSL handshake and feeds/collects QUIC crypto data. (feature `boring`)
//! - [`ffi`] — the raw `SSL_QUIC_METHOD` callbacks + any bindings not surfaced
//!   by `aws-lc-sys`. (feature `boring`)
//!
//! Milestone status: M1.1 = crypto key schedule (this file + `crypto/`) —
//! implemented + RFC-vector-tested. M1.2/M1.3 = session + config over BoringSSL
//! (feature `boring`) — in progress. DONE-gate = on-wire QUIC JA4 == Chrome q13.

pub mod crypto;
pub mod error;
pub mod fingerprint;
pub mod level;
pub mod session;
pub mod verify;

#[cfg(feature = "boring")]
pub mod config;
#[cfg(feature = "boring")]
pub(crate) mod ffi;

pub use error::Error;
pub use verify::{ExternalSigner, ExternalSignerError, ECDSA_SECP256R1_SHA256};

#[cfg(feature = "boring")]
pub fn bind_handshake_waker(waker: Option<&std::task::Waker>) {
    ffi::external_key::bind_handshake_waker(waker);
}

/// Install `chain` and `signer` on `ctx`. The private key is not read.
///
/// # Safety
/// `ctx` must be a live context exclusively owned by the caller.
#[cfg(feature = "boring")]
pub unsafe fn install_external_identity(
    ctx: *mut aws_lc_sys::SSL_CTX,
    chain: &[Vec<u8>],
    signer: &std::sync::Arc<dyn ExternalSigner>,
) -> Result<(), Error> {
    ffi::external_key::install(ctx, chain, signer)
}

/// Remember `signer` for this `SSL`. BoringSSL's method table is static;
/// the callback looks the signer up by the `SSL` pointer.
///
/// # Safety
/// `ssl` must be live. Call [`detach_signer`] before `SSL_free`.
#[cfg(feature = "boring")]
pub unsafe fn attach_signer(ssl: *mut aws_lc_sys::SSL, signer: std::sync::Arc<dyn ExternalSigner>) {
    ffi::external_key::attach(ssl, signer);
}

/// Drop the signer recorded for `ssl`. Safe if none was attached.
///
/// # Safety
/// `ssl` must still be allocated.
#[cfg(feature = "boring")]
pub unsafe fn detach_signer(ssl: *mut aws_lc_sys::SSL) {
    ffi::external_key::detach(ssl);
}

#[cfg(test)]
mod datagram_limit_tests {
    use quinn_proto::transport_parameters::advertised_max_datagram_frame_size;
    use quinn_proto::{TransportConfig, VarInt};

    #[test]
    fn vendored_quinn_advertises_chrome_datagram_limit() {
        let config = TransportConfig::default();
        assert_eq!(limit(&config), Some(65_536));

        let mut exact = TransportConfig::default();
        exact.datagram_receive_buffer_size(Some(65_536));
        assert_eq!(limit(&exact), Some(65_536));

        let mut just_under = TransportConfig::default();
        just_under.datagram_receive_buffer_size(Some(65_535));
        assert_eq!(limit(&just_under), Some(65_535));

        let mut smaller = TransportConfig::default();
        smaller.datagram_receive_buffer_size(Some(1_000));
        assert_eq!(limit(&smaller), Some(1_000));

        let mut above = TransportConfig::default();
        above.datagram_receive_buffer_size(Some(65_537));
        assert_eq!(limit(&above), Some(65_536));

        let mut disabled = TransportConfig::default();
        disabled.datagram_receive_buffer_size(None);
        assert_eq!(limit(&disabled), None);
    }

    fn limit(config: &TransportConfig) -> Option<u64> {
        advertised_max_datagram_frame_size(config).map(VarInt::into_inner)
    }

    /// The block `Endpoint::connect` hands the crypto session is what the
    /// enrolled rewrite starts from. Its `max_datagram_frame_size` (0x20) is
    /// Chrome's 65536 before any rewrite, not stock quinn's 65535.
    #[test]
    fn quinn_connect_hands_the_session_chrome_datagram_limit() {
        use quinn_proto::crypto::{ClientConfig as CryptoClientConfig, Session};
        use quinn_proto::transport_parameters::TransportParameters;
        use quinn_proto::{ClientConfig, ConnectError, Endpoint, EndpointConfig};
        use std::sync::{Arc, Mutex};

        struct Capture(Mutex<Option<Vec<u8>>>);

        impl CryptoClientConfig for Capture {
            fn start_session(
                self: Arc<Self>,
                _version: u32,
                _server_name: &str,
                params: &TransportParameters,
            ) -> Result<Box<dyn Session>, ConnectError> {
                let mut encoded = Vec::new();
                params.write(&mut encoded);
                *self.0.lock().expect("capture lock") = Some(encoded);
                Err(ConnectError::EndpointStopping)
            }
        }

        let capture = Arc::new(Capture(Mutex::new(None)));
        let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, false, None);
        let attempt = endpoint.connect(
            std::time::Instant::now(),
            ClientConfig::new(capture.clone()),
            "192.0.2.1:443".parse().expect("address"),
            "relay.invalid",
        );
        assert!(matches!(attempt, Err(ConnectError::EndpointStopping)));
        let encoded = capture
            .0
            .lock()
            .expect("capture lock")
            .take()
            .expect("quinn handed the session its transport parameters");
        let datagram: Vec<u64> = parameters(&encoded)
            .into_iter()
            .filter(|(id, _)| *id == 0x20)
            .map(|(_, value)| {
                let (limit, used) = varint(&value, 0).expect("0x20 is one varint");
                assert_eq!(used, value.len(), "0x20 carries one varint");
                limit
            })
            .collect();
        assert_eq!(datagram, vec![65_536]);
    }

    fn parameters(mut input: &[u8]) -> Vec<(u64, Vec<u8>)> {
        let mut out = Vec::new();
        while !input.is_empty() {
            let (id, next) = varint(input, 0).expect("parameter id");
            let (len, start) = varint(input, next).expect("parameter length");
            let end = start + usize::try_from(len).expect("length fits");
            out.push((id, input[start..end].to_vec()));
            input = &input[end..];
        }
        out
    }

    fn varint(input: &[u8], at: usize) -> Option<(u64, usize)> {
        let first = *input.get(at)?;
        let len = 1usize << (first >> 6);
        let mut value = u64::from(first & 0x3f);
        for byte in input.get(at + 1..at + len)? {
            value = (value << 8) | u64::from(*byte);
        }
        Some((value, at + len))
    }
}
