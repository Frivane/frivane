//! Safe-ish RAII wrapper around a single BoringSSL `SSL` object driven in QUIC
//! mode. Everything `unsafe` about the handshake is confined to this file.
//!
//! The wrapper also owns the [`SessionState`] that the callbacks reach through
//! ex_data, so one value fixes the release order: `SSL_free` first, then the
//! state.

use std::ffi::CString;
use std::net::IpAddr;
use std::os::raw::c_int;
use std::ptr::NonNull;

use crate::config::ctx::SslCtx;
use crate::level::Level;
use crate::session::state::SessionState;
use crate::session::state_cell::OwnedState;
use crate::Error;

/// `SSL_ERROR_WANT_READ` — the handshake is waiting for peer data, which for
/// QUIC means "nothing to do until more CRYPTO frames arrive".
const SSL_ERROR_WANT_READ: c_int = 2;
const SSL_ERROR_WANT_PRIVATE_KEY_OPERATION: c_int = 13;

pub(crate) struct Ssl {
    ssl: NonNull<aws_lc_sys::SSL>,
    /// The state the QUIC and certificate callbacks reach through ex_data.
    /// `Drop` frees `ssl` before this field is dropped.
    state: OwnedState,
}

// SAFETY: moving an exclusively owned SSL object, together with its owned
// state (itself `Send`), to another thread is permitted. Concurrent use is
// not: `Ssl` stays `!Sync`, BoringSession serializes even read-only C calls
// through its `Mutex<Ssl>`, and BoringSSL runs the callbacks on the thread
// making the SSL call.
unsafe impl Send for Ssl {}

impl Ssl {
    /// Create a client `SSL` from `ctx` that owns `state` for the QUIC and
    /// certificate callbacks.
    pub fn new_client(
        ctx: &SslCtx,
        state: SessionState,
        ech_config_list: Option<&[u8]>,
        profile: &aegis_chrome_profile::ChromeProfile,
    ) -> Result<Self, Error> {
        // SAFETY: `ctx` is a live, fully configured SSL_CTX.
        let ssl = NonNull::new(unsafe { aws_lc_sys::SSL_new(ctx.as_ptr()) })
            .ok_or(Error::Ssl("SSL_new"))?;
        let this = Self::from_owned(ssl, state)?;
        // SAFETY: this owns the live session for the duration of these setters.
        unsafe {
            let quic = profile;
            if let Some(list) = ech_config_list {
                if list.is_empty()
                    || aws_lc_sys::SSL_set1_ech_config_list(ssl.as_ptr(), list.as_ptr(), list.len())
                        != 1
                {
                    return Err(Error::Ssl("set ECH config list"));
                }
            } else if quic.quic.ech_grease {
                aws_lc_sys::SSL_set_enable_ech_grease(ssl.as_ptr(), 1);
            }
        }
        Ok(this)
    }

    /// Adopt a freshly created SSL reference and attach its owned state.
    fn from_owned(ssl: NonNull<aws_lc_sys::SSL>, state: SessionState) -> Result<Self, Error> {
        // From here on `Drop` frees the SSL and then the state, on every path.
        let this = Ssl {
            ssl,
            state: OwnedState::new(state),
        };
        // SAFETY: `ssl` is live and exclusively owned by `this`, which frees it
        // before dropping the attached state.
        unsafe {
            if !super::ex_data::attach(ssl.as_ptr(), &this.state) {
                return Err(Error::Ssl("attach session state"));
            }
            aws_lc_sys::SSL_set_connect_state(ssl.as_ptr());
        }
        Ok(this)
    }

    #[cfg(feature = "browser-family-firefox")]
    pub(crate) fn from_firefox(
        session: aegis_family_firefox::bindings::PreparedSession,
        state: SessionState,
    ) -> Result<Self, Error> {
        Self::from_owned(session.into_raw(), state)
    }

    pub fn as_ptr(&self) -> *mut aws_lc_sys::SSL {
        self.ssl.as_ptr()
    }

    /// Exclusive access to the session state outside the callbacks.
    ///
    /// `&mut self` excludes every SSL call on this object for the duration of
    /// `f`, so no callback entry can be live. A callback that `f` triggers by
    /// hand through a raw `SSL*` is refused, not aliased.
    pub fn with_state<R>(&mut self, f: impl FnOnce(&mut SessionState) -> R) -> R {
        self.state
            .enter(f)
            .expect("session state entered twice through &mut Ssl")
    }

    /// Set SNI and enable hostname (or IP) verification.
    ///
    /// `send_sni` only controls whether the name is *advertised*; certificate
    /// verification against it always stays on. A literal IP never carries SNI
    /// (browsers omit it), regardless of the flag.
    pub fn set_server_name(&mut self, name: &str, send_sni: bool) -> Result<(), Error> {
        let c = CString::new(name).map_err(|_| Error::Ssl("server name contains NUL"))?;
        unsafe {
            if name.parse::<IpAddr>().is_ok() {
                // No SNI for a literal IP (as browsers do); verify the IP instead.
                let param = aws_lc_sys::SSL_get0_param(self.as_ptr());
                if param.is_null()
                    || aws_lc_sys::X509_VERIFY_PARAM_set1_ip_asc(param, c.as_ptr()) != 1
                {
                    return Err(Error::Ssl("set IP verification"));
                }
            } else {
                if send_sni && aws_lc_sys::SSL_set_tlsext_host_name(self.as_ptr(), c.as_ptr()) != 1
                {
                    return Err(Error::Ssl("set SNI"));
                }
                if aws_lc_sys::SSL_set1_host(self.as_ptr(), c.as_ptr()) != 1 {
                    return Err(Error::Ssl("set hostname verification"));
                }
            }
        }
        Ok(())
    }

    /// Advertise ALPS for the given ALPN protocol, as Chrome does for HTTP/3.
    pub fn enable_alps(&mut self, proto: &[u8]) -> Result<(), Error> {
        unsafe {
            aws_lc_sys::SSL_set_alps_use_new_codepoint(self.as_ptr(), 1);
            let settings: [u8; 0] = [];
            if aws_lc_sys::SSL_add_application_settings(
                self.as_ptr(),
                proto.as_ptr(),
                proto.len(),
                settings.as_ptr(),
                settings.len(),
            ) != 1
            {
                return Err(Error::Ssl("enable ALPS"));
            }
        }
        Ok(())
    }

    /// Set the `quic_transport_parameters` extension payload.
    pub fn set_transport_params(&mut self, params: &[u8]) -> Result<(), Error> {
        // BoringSSL rejects an empty parameter block outright
        // (QUIC_TRANSPORT_PARAMETERS_MISCONFIGURED); catch it here so the
        // failure names the cause instead of surfacing as an empty flight.
        if params.is_empty() {
            return Err(Error::Ssl("empty QUIC transport parameters"));
        }
        unsafe {
            if aws_lc_sys::SSL_set_quic_transport_params(
                self.as_ptr(),
                params.as_ptr(),
                params.len(),
            ) != 1
            {
                return Err(Error::Ssl("set QUIC transport parameters"));
            }
        }
        Ok(())
    }

    /// The peer's `quic_transport_parameters`, once received.
    pub fn peer_transport_params(&self) -> Option<Vec<u8>> {
        unsafe {
            let mut ptr = std::ptr::null();
            let mut len = 0usize;
            aws_lc_sys::SSL_get_peer_quic_transport_params(self.as_ptr(), &mut ptr, &mut len);
            if ptr.is_null() || len == 0 {
                None
            } else {
                // Never let a borrow of C-owned memory outlive the SSL lock.
                Some(std::slice::from_raw_parts(ptr, len).to_vec())
            }
        }
    }

    /// The encryption level BoringSSL currently expects to read at.
    pub fn read_level(&self) -> Level {
        let raw = unsafe { aws_lc_sys::SSL_quic_read_level(self.as_ptr()) };
        Level::from_native(raw).unwrap_or(Level::Initial)
    }

    /// Feed received CRYPTO-frame bytes at `level`.
    pub fn provide_data(&mut self, level: Level, data: &[u8]) -> Result<(), Error> {
        unsafe {
            if aws_lc_sys::SSL_provide_quic_data(
                self.as_ptr(),
                level.as_native(),
                data.as_ptr(),
                data.len(),
            ) != 1
            {
                return Err(Error::Ssl("SSL_provide_quic_data"));
            }
        }
        Ok(())
    }

    /// Drive the handshake. Returns `Ok(true)` once it has completed,
    /// `Ok(false)` while more peer data is needed.
    pub fn do_handshake(&mut self) -> Result<bool, Error> {
        let rc = unsafe { aws_lc_sys::SSL_do_handshake(self.as_ptr()) };
        if rc == 1 {
            return Ok(true);
        }
        match unsafe { aws_lc_sys::SSL_get_error(self.as_ptr(), rc) } {
            SSL_ERROR_WANT_READ | SSL_ERROR_WANT_PRIVATE_KEY_OPERATION => Ok(false),
            _ => Err(Error::Ssl("SSL_do_handshake")),
        }
    }

    /// Process post-handshake messages (e.g. NewSessionTicket).
    pub fn process_post_handshake(&mut self) -> Result<(), Error> {
        unsafe {
            if aws_lc_sys::SSL_process_quic_post_handshake(self.as_ptr()) != 1 {
                return Err(Error::Ssl("SSL_process_quic_post_handshake"));
            }
        }
        Ok(())
    }

    pub fn is_handshake_done(&self) -> bool {
        unsafe { aws_lc_sys::SSL_in_init(self.as_ptr()) == 0 }
    }

    /// Negotiated ALPN protocol, if any.
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        unsafe {
            let mut ptr = std::ptr::null();
            let mut len = 0u32;
            aws_lc_sys::SSL_get0_alpn_selected(self.as_ptr(), &mut ptr, &mut len);
            if ptr.is_null() || len == 0 {
                None
            } else {
                Some(std::slice::from_raw_parts(ptr, len as usize).to_vec())
            }
        }
    }

    /// TLS exporter (RFC 8446 §7.5), used by quinn for keying material export.
    pub fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), Error> {
        unsafe {
            let rc = aws_lc_sys::SSL_export_keying_material(
                self.as_ptr(),
                out.as_mut_ptr(),
                out.len(),
                label.as_ptr() as *const _,
                label.len(),
                context.as_ptr(),
                context.len(),
                1,
            );
            if rc != 1 {
                return Err(Error::Crypto("SSL_export_keying_material"));
            }
        }
        Ok(())
    }
}

impl Drop for Ssl {
    fn drop(&mut self) {
        // SAFETY: this wrapper holds the only reference from SSL_new. The
        // `state` field is dropped after this body returns, so SSL_free has
        // already released the ex_data alias and no callback can follow.
        // Detach an external signer first so a late callback cannot see a
        // freed SSL pointer.
        unsafe {
            super::external_key::detach(self.ssl.as_ptr());
            aws_lc_sys::SSL_free(self.ssl.as_ptr());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use super::*;
    use crate::config::ctx::Trust;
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

    fn probed_state(dropped: &Arc<AtomicBool>) -> SessionState {
        let mut state = SessionState::new();
        state.peer_verifier = Some((
            Arc::new(DropProbe(dropped.clone())),
            "probe.invalid".to_string(),
        ));
        state
    }

    fn ctx() -> SslCtx {
        SslCtx::new_chrome(&[b"h3"], &Trust::System).expect("build Chrome QUIC context")
    }

    #[test]
    fn dropping_an_ssl_releases_its_state() {
        let ctx = ctx();
        let dropped = Arc::new(AtomicBool::new(false));
        let ssl =
            Ssl::new_client(&ctx, probed_state(&dropped), None, ctx.profile()).expect("create SSL");
        assert!(!dropped.load(Ordering::SeqCst));
        drop(ssl);
        assert!(dropped.load(Ordering::SeqCst));
    }

    /// An empty ECH list fails after the state has been attached; the error
    /// path frees the SSL and then the state.
    #[test]
    fn failed_construction_releases_the_state() {
        let ctx = ctx();
        let dropped = Arc::new(AtomicBool::new(false));
        let result = Ssl::new_client(&ctx, probed_state(&dropped), Some(&[]), ctx.profile());
        assert!(matches!(result, Err(Error::Ssl("set ECH config list"))));
        assert!(dropped.load(Ordering::SeqCst));
    }
}
