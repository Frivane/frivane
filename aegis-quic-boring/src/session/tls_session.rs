//! The `quinn_proto::crypto::Session` implementation.
//!
//! This is the state machine seam: quinn calls `read_handshake` /
//! `write_handshake`, we drive BoringSSL, and the QUIC callbacks fill
//! [`SessionState`], which we then translate into quinn `Keys`.
//!
//! The state is owned by the `Ssl` wrapper (see `session::state_cell`), and
//! this file reaches it only through `Ssl::with_state` under the same lock as
//! every SSL call.

use std::any::Any;
use std::sync::Mutex;

use quinn_proto::crypto::{
    ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, Session,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectionId, Side, TransportError, TransportErrorCode};

use crate::crypto::{keys, retry};
use crate::ffi::ssl::Ssl;
use crate::session::handshake_data::HandshakeData;
use crate::session::state::SessionState;

#[cfg(feature = "browser-family-firefox")]
#[path = "firefox_session.rs"]
mod firefox_session;

pub struct BoringSession {
    // All calls into the non-thread-safe C object, including getters and
    // exporters required by shared Session methods, and every access to the
    // session state the callbacks share, hold this lock. `Ssl` owns that state
    // and frees the SSL before it.
    ssl: Mutex<Ssl>,
    version: crate::crypto::version::Version,
    server_name: Option<String>,
    side: Side,
    /// Set once `handshake_data` has been reported to quinn.
    handshake_data_reported: bool,
    ech_required: bool,
    hello_reported: bool,
    finished_reported: bool,
    #[cfg(feature = "browser-family-firefox")]
    firefox: bool,
}

pub(crate) struct ClientSessionParams<'a> {
    pub version: crate::crypto::version::Version,
    pub server_name: &'a str,
    pub alpn: &'a [Vec<u8>],
    pub transport: &'a TransportParameters,
    pub send_sni: bool,
    pub ech_config_list: Option<&'a [u8]>,
    pub verifier: Option<std::sync::Arc<dyn crate::verify::PeerVerifier>>,
    pub external: Option<std::sync::Arc<dyn crate::verify::ExternalSigner>>,
}

impl BoringSession {
    /// Build a client session. The `Ssl` takes ownership of the state the
    /// callbacks reach, so it stays valid for as long as they can run.
    pub(crate) fn new_client(
        ctx: &crate::config::ctx::SslCtx,
        options: ClientSessionParams<'_>,
    ) -> Result<Self, crate::Error> {
        let ClientSessionParams {
            server_name,
            alpn,
            transport: params,
            send_sni,
            ech_config_list,
            verifier,
            external,
            version,
        } = options;
        let profile = ctx.profile();
        let mut state = SessionState::new();
        state.version = version;
        state.peer_verifier = verifier.map(|verifier| (verifier, server_name.to_string()));
        let mut ssl = Ssl::new_client(ctx, state, ech_config_list, profile)?;
        if let Some(signer) = external {
            crate::ffi::external_key::attach(ssl.as_ptr(), signer);
        }

        ssl.set_server_name(server_name, send_sni)?;
        // Chrome negotiates ALPS for HTTP/3.
        if profile.quic.alps_new_codepoint {
            if let Some(h3) = alpn.iter().find(|p| p.as_slice() == b"h3") {
                ssl.enable_alps(h3)?;
            }
        }

        let mut encoded = Vec::new();
        params.write(&mut encoded);
        // Quinn does not emit Chrome's version_information or the Google
        // connection-options tag, and it adds parameters Chrome does not send.
        // Vendored quinn-proto already encodes a datagram limit of 65536 when
        // the receive buffer allows it. Rewrite the bytes BoringSSL will put
        // in this ClientHello. The connection's own parameter state stays
        // quinn's.
        encoded = crate::session::chrome_transport::chrome_client_parameters_for_profile(
            &encoded, profile,
        )
        .map_err(crate::Error::Ssl)?;
        if version == crate::crypto::version::Version::V2 {
            encoded = crate::session::quic_v2::transport_parameters(&encoded)?;
        }
        ssl.set_transport_params(&encoded)?;

        Ok(BoringSession {
            ssl: Mutex::new(ssl),
            version,
            server_name: Some(server_name.to_string()),
            side: Side::Client,
            handshake_data_reported: false,
            ech_required: ech_config_list.is_some(),
            hello_reported: false,
            finished_reported: false,
            #[cfg(feature = "browser-family-firefox")]
            firefox: false,
        })
    }

    fn tls_error(what: &'static str) -> TransportError {
        TransportError {
            code: TransportErrorCode::crypto(0x50), // internal_error alert
            frame: None,
            reason: what.to_string(),
        }
    }

    /// Map an alert recorded by the `send_alert` callback onto a quinn error.
    fn alert_error(ssl: &mut Ssl) -> Option<TransportError> {
        ssl.with_state(|state| state.alert)
            .map(|alert| TransportError {
                code: TransportErrorCode::crypto(alert),
                frame: None,
                reason: format!("TLS alert {alert}"),
            })
    }
}

impl Session for BoringSession {
    fn chrome_initial_flight(&self) -> bool {
        #[cfg(feature = "browser-family-firefox")]
        if self.firefox {
            return false;
        }
        self.side.is_client()
    }
    #[cfg(feature = "browser-family-firefox")]
    fn firefox_initial_flight(&self) -> bool {
        self.firefox && self.side.is_client()
    }
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        keys::initial_keys_for_version(dst_cid, side, self.version)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.handshake_data_reported {
            return None;
        }
        Some(Box::new(HandshakeData {
            protocol: self.ssl.lock().expect("SSL lock poisoned").alpn_protocol(),
            server_name: self.server_name.clone(),
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        // Chain verification is done by BoringSSL against the configured trust
        // anchors; exporting the parsed chain to the application is not needed
        // by AEGIS and is deliberately not implemented rather than faked.
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        self.ssl
            .lock()
            .expect("SSL lock poisoned")
            .with_state(|state| state.early_keys())
    }

    fn early_data_accepted(&self) -> Option<bool> {
        // 0-RTT is not offered by this profile.
        None
    }

    fn is_handshaking(&self) -> bool {
        !self
            .ssl
            .lock()
            .expect("SSL lock poisoned")
            .is_handshake_done()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        let mut ssl = self.ssl.lock().expect("SSL lock poisoned");
        let level = ssl.read_level();
        ssl.provide_data(level, buf)
            .map_err(|_| Self::tls_error("SSL_provide_quic_data"))?;

        let done = if ssl.is_handshake_done() {
            ssl.process_post_handshake()
                .map_err(|_| Self::tls_error("post-handshake"))?;
            true
        } else {
            ssl.do_handshake().map_err(|_| {
                Self::alert_error(&mut ssl).unwrap_or_else(|| Self::tls_error("handshake failed"))
            })?
        };
        if done && self.ech_required && unsafe { aws_lc_sys::SSL_ech_accepted(ssl.as_ptr()) } != 1 {
            super::explain::finished(true, false);
            return Err(Self::tls_error("required ECH was not accepted"));
        }

        if done && !self.finished_reported {
            self.finished_reported = true;
            super::explain::finished(self.ech_required, true);
        }
        // quinn wants `true` exactly once, when handshake data first becomes
        // available — which for TLS 1.3 is when ALPN/SNI are settled, i.e. as
        // soon as the peer's first flight has been processed.
        let has_alpn = ssl.alpn_protocol().is_some();
        drop(ssl);
        if !self.handshake_data_reported && (done || has_alpn) {
            self.handshake_data_reported = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        match self
            .ssl
            .lock()
            .expect("SSL lock poisoned")
            .peer_transport_params()
        {
            None => Ok(None),
            Some(raw) => {
                let mut cursor = std::io::Cursor::new(raw);
                TransportParameters::read(self.side, &mut cursor)
                    .map(Some)
                    .map_err(|e| TransportError {
                        code: TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
                        frame: None,
                        reason: e.to_string(),
                    })
            }
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let mut ssl = self.ssl.lock().expect("SSL lock poisoned");
        // Kick the handshake so BoringSSL produces the first flight (the
        // ClientHello) without waiting for peer data.
        if !ssl.is_handshake_done() {
            let _ = ssl.do_handshake();
        }
        let start = buf.len();
        let keys = ssl.with_state(|state| {
            state.take_handshake_data(buf);
            state.take_next_keys()
        });
        if !self.hello_reported && buf.len() > start {
            self.hello_reported = true;
            super::explain::hello(&buf[start..], self.ech_required);
        }
        keys
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.ssl
            .lock()
            .expect("SSL lock poisoned")
            .with_state(|state| state.next_1rtt_keys())
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        retry::is_valid_for_version(orig_dst_cid, header, payload, self.version)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.ssl
            .lock()
            .expect("SSL lock poisoned")
            .export_keying_material(output, label, context)
            .map_err(|_| ExportKeyingMaterialError)
    }
}

#[cfg(test)]
mod tests {
    use std::os::raw::{c_int, c_long, c_void};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, OnceLock};

    use super::*;
    use crate::config::ctx::{SslCtx, Trust};
    use crate::verify::PeerVerifier;

    /// Sets its flag when the session state that owns it is dropped.
    struct DropProbe(Arc<AtomicBool>);

    impl PeerVerifier for DropProbe {
        fn verify(&self, _chain: &[&[u8]], _server_name: &str) -> Result<(), u8> {
            Err(42)
        }
    }

    impl Drop for DropProbe {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// Records, from AWS-LC's own ex_data cleanup inside `SSL_free`, whether
    /// the session state was still alive at that moment.
    struct FreeWitness {
        state_dropped: Arc<AtomicBool>,
        ssl_freed: AtomicBool,
        state_alive_at_ssl_free: AtomicBool,
    }

    unsafe extern "C" fn witness_free(
        _parent: *mut c_void,
        pointer: *mut c_void,
        _data: *mut aws_lc_sys::CRYPTO_EX_DATA,
        _index: c_int,
        _argl: c_long,
        _argp: *mut c_void,
    ) {
        if pointer.is_null() {
            return;
        }
        // SAFETY: only this test stores a FreeWitness at the witness index,
        // and the witness outlives the SSL it is attached to.
        let witness = unsafe { &*(pointer as *const FreeWitness) };
        let alive = !witness.state_dropped.load(Ordering::SeqCst);
        witness
            .state_alive_at_ssl_free
            .store(alive, Ordering::SeqCst);
        witness.ssl_freed.store(true, Ordering::SeqCst);
    }

    fn witness_index() -> c_int {
        static INDEX: OnceLock<c_int> = OnceLock::new();
        *INDEX.get_or_init(|| {
            // SAFETY: a dedicated index with only a free hook and no argp.
            let index = unsafe {
                aws_lc_sys::SSL_get_ex_new_index(
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    None,
                    Some(witness_free),
                )
            };
            assert!(index >= 0, "allocate witness ex_data index");
            index
        })
    }

    fn params() -> TransportParameters {
        // Use a complete client block: the selected Chrome recipe requires
        // Quinn's source CID and retained parameters before SSL starts.
        let encoded = crate::session::chrome_transport::tests::quinn_enrolled_block();
        TransportParameters::read(Side::Server, &mut encoded.as_slice()).expect("decode parameters")
    }

    fn session(ctx: &SslCtx, verifier: Option<Arc<dyn PeerVerifier>>) -> BoringSession {
        BoringSession::new_client(
            ctx,
            ClientSessionParams {
                server_name: "probe.invalid",
                alpn: &[b"h3".to_vec()],
                transport: &params(),
                send_sni: true,
                ech_config_list: None,
                verifier,
                external: None,
                version: crate::crypto::version::Version::V1,
            },
        )
        .expect("start client session")
    }

    /// Repeated callbacks and state takes through the quinn surface, then a
    /// drop that frees the SSL before the state the callbacks reach.
    #[test]
    fn dropping_a_session_frees_ssl_before_its_state() {
        let ctx = SslCtx::new_chrome(&[b"h3"], &Trust::System).expect("context");
        let dropped = Arc::new(AtomicBool::new(false));
        // Declared before the session so that it outlives it on every path.
        let witness = FreeWitness {
            state_dropped: dropped.clone(),
            ssl_freed: AtomicBool::new(false),
            state_alive_at_ssl_free: AtomicBool::new(false),
        };
        let probe: Arc<dyn PeerVerifier> = Arc::new(DropProbe(dropped.clone()));
        let mut session = session(&ctx, Some(probe));

        let mut first = Vec::new();
        assert!(session.write_handshake(&mut first).is_none());
        assert!(!first.is_empty(), "first take returns the ClientHello");
        let mut second = Vec::new();
        assert!(session.write_handshake(&mut second).is_none());
        assert!(
            second.is_empty(),
            "a repeated take does not duplicate bytes"
        );

        let raw = session.ssl.lock().expect("SSL lock").as_ptr();
        // SAFETY: `raw` is live; the witness outlives the session.
        let attached = unsafe {
            aws_lc_sys::SSL_set_ex_data(
                raw,
                witness_index(),
                &witness as *const FreeWitness as *mut c_void,
            )
        };
        assert_eq!(attached, 1);
        assert!(!dropped.load(Ordering::SeqCst));

        drop(session);
        assert!(witness.ssl_freed.load(Ordering::SeqCst), "SSL_free ran");
        assert!(
            witness.state_alive_at_ssl_free.load(Ordering::SeqCst),
            "session state was freed before its SSL"
        );
        assert!(dropped.load(Ordering::SeqCst), "session state was released");
    }

    /// An alert recorded by the callback during a failed handshake is the
    /// error reported to quinn.
    #[test]
    fn handshake_failure_reports_the_callback_alert() {
        let ctx = SslCtx::new_chrome(&[b"h3"], &Trust::System).expect("context");
        let mut session = session(&ctx, None);
        let mut hello = Vec::new();
        session.write_handshake(&mut hello);
        assert!(!hello.is_empty());

        // A ServerHello whose one-byte body cannot be parsed.
        let error = session
            .read_handshake(&[0x02, 0x00, 0x00, 0x01, 0x00])
            .expect_err("malformed ServerHello must fail");
        let alert: u8 = error
            .reason
            .strip_prefix("TLS alert ")
            .unwrap_or_else(|| panic!("not an alert error: {}", error.reason))
            .parse()
            .expect("alert number");
        assert_eq!(error.code, TransportErrorCode::crypto(alert));
        assert!(session.is_handshaking());
    }
}
