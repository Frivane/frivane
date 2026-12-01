//! Chrome-class outer TLS for the enrolled carriers (AWS-LC).
//!
//! The enrolled secure-h2, secure-ws, web-response and enrollment carriers
//! used to send a plain rustls ClientHello. A live capture against Chrome 157
//! measured it as `t13d0910h2_f91f431d341e_6a7d638fc319` against Chrome's
//! `t13?1518h2_8daaf6152771_4980c97edce0`. This stack sends the checked-in
//! Chrome profile instead: GREASE, extension permutation, TLS 1.3 and 1.2 in
//! `supported_versions` with Chrome's cipher list, X25519MLKEM768 and X25519
//! key shares, brotli certificate compression, OCSP and SCT requests, ALPS for
//! h2, real or GREASE ECH, ALPN `h2, http/1.1`, and the profile's measured
//! opaque extensions.
//!
//! Every enrolled outer property stays where it was:
//!
//! - Trust. Only the explicit roots handed to [`ChromeOuterConnector::new`]
//!   authenticate the relay. The chain is checked by the same rustls WebPKI
//!   verifier the rustls stack uses, from AWS-LC's custom-verify callback.
//!   AWS-LC's own store is never loaded, so no platform root is consulted.
//! - TLS 1.3 only. TLS 1.2 is offered because Chrome offers it. A TLS 1.2
//!   server is refused inside the certificate callback, before the client
//!   key exchange or any application byte.
//! - Required ECH. A list AWS-LC cannot offer is refused before any I/O
//!   (`ech_policy::effective_ech_config_list`). Acceptance is required. An
//!   authenticated rejection is verified for the ECH public name with the same
//!   explicit roots and surfaces as [`AuthenticatedEchRetry`] for the existing
//!   one-retry rotation policy.
//! - No resumption, no 0-RTT and no key log: every connection gets a fresh
//!   context and never sets a session.
//! - Error kinds. A transport reset or EOF keeps its `io::ErrorKind`, as
//!   tokio-rustls does, so a reset handshake is still a retryable carrier
//!   outage. Every TLS refusal (certificate, alert, version, ECH) is
//!   `InvalidData` and stays terminal.
//!
//! The vendored AWS-LC 0.44 patch (`third_party/aws-lc-sys`) closes the two
//! TCP ClientHello gaps that stock 0.44 left open:
//!
//! - TCP `signature_algorithms` starts with one GREASE scheme (`0x?a?a`) and
//!   then the profile list. That value is not a verify preference.
//!   `SSL_CTX_set_verify_algorithm_prefs` still rejects a GREASE code point.
//!   QUIC and DTLS do not get the prefix: their captures have none.
//! - `0x12e0` and `0xca34` are shuffled with the built-in extensions on the
//!   outer ClientHello. The inner ECH ClientHello does not carry them.
//!
//! [`AuthenticatedEchRetry`]: crate::outer_tls_refusal::AuthenticatedEchRetry

use crate::outer_tls_refusal::{AuthenticatedEchRetry, RelayOuterKeyNotChromeCompatible};
use aws_lc_sys as ssl;
use rustls::client::danger::ServerCertVerifier;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::cell::Cell;
use std::ffi::{c_int, c_uint, c_void, CString};
use std::io::{self, Read};
use std::pin::Pin;
use std::ptr::NonNull;
use std::sync::{Arc, OnceLock};
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[doc(hidden)]
pub mod opaque;
use opaque::add_opaque_extensions;
#[cfg(test)]
use opaque::trust_anchor_list;

#[cfg(test)]
std::thread_local! {
    static DROP_TRACE: std::cell::RefCell<Option<Vec<&'static str>>> = const {
        std::cell::RefCell::new(None)
    };
}

#[cfg(test)]
fn trace_drop(event: &'static str) {
    DROP_TRACE.with(|trace| {
        if let Some(events) = trace.borrow_mut().as_mut() {
            events.push(event);
        }
    });
}

const TLS1_2_VERSION: u16 = 0x0303;
const TLS1_3_VERSION: u16 = 0x0304;
const SSL_VERIFY_PEER: c_int = 1;
const SSL_ERROR_WANT_READ: c_int = 2;
const SSL_ERROR_WANT_WRITE: c_int = 3;
const SSL_ERROR_ZERO_RETURN: c_int = 6;
const SSL_R_ECH_REJECTED: c_int = 319;
const SSL_AD_REASON_OFFSET: c_int = 1000;
const ALERT_HANDSHAKE_FAILURE: u8 = 40;
const ALERT_BAD_CERTIFICATE: u8 = 42;
const ALERT_UNSUPPORTED_CERTIFICATE: u8 = 43;
const ALERT_CERTIFICATE_REVOKED: u8 = 44;
const ALERT_CERTIFICATE_EXPIRED: u8 = 45;
const ALERT_UNKNOWN_CA: u8 = 48;
const ALERT_DECODE_ERROR: u8 = 50;
const ALERT_PROTOCOL_VERSION: u8 = 70;
const ALERT_INTERNAL_ERROR: u8 = 80;
const ALERT_UNSUPPORTED_EXTENSION: u8 = 110;
/// The draft TrustAnchorIDs code point. A server may answer it in TLS 1.3
/// EncryptedExtensions; its list is validated and never installed as trust.
const TRUST_ANCHORS: u16 = 0xca34;
const MAX_DECOMPRESSED_CERT_CHAIN: usize = 16 * 1024 * 1024;
const MAX_BUFFERED_CIPHERTEXT: usize = 64 * 1024;
const IO_CHUNK: usize = 16 * 1024;

/// Prepared Chrome-class outer TLS: explicit roots, the offered ALPN list and
/// an optional required ECH list. Cloning shares the prepared configuration.
#[derive(Clone)]
pub struct ChromeOuterConnector {
    config: Arc<Config>,
}

struct Config {
    verifier: Arc<WebPkiServerVerifier>,
    alpn: Vec<Vec<u8>>,
    ech_config_list: Option<Vec<u8>>,
    profile: &'static aegis_chrome_profile::ChromeProfile,
}

impl std::fmt::Debug for ChromeOuterConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChromeOuterConnector")
            .field("alpn", &self.config.alpn.len())
            .field("ech_required", &self.config.ech_config_list.is_some())
            .finish()
    }
}

impl ChromeOuterConnector {
    /// Prepare the connector. Every AWS-LC setting, the ALPN list and the ECH
    /// list are applied once to a throwaway context here, so a configuration
    /// AWS-LC refuses fails before any socket exists.
    pub fn new(
        roots: rustls::RootCertStore,
        alpn: &[Vec<u8>],
        ech_config_list: Option<Vec<u8>>,
    ) -> anyhow::Result<Self> {
        Self::new_for_profile_selection(roots, alpn, ech_config_list, None)
    }

    /// Prepare a connector for one admitted catalog identity. The caller
    /// authenticates the selection separately; this constructor refuses an
    /// unknown identity before allocating a TLS context or opening a socket.
    pub fn new_for_profile_selection(
        roots: rustls::RootCertStore,
        alpn: &[Vec<u8>],
        ech_config_list: Option<Vec<u8>>,
        selected_id: Option<&str>,
    ) -> anyhow::Result<Self> {
        let profile = aegis_chrome_profile::profile_for_selection(selected_id)
            .map_err(|reason| anyhow::anyhow!(reason))?;
        anyhow::ensure!(!roots.is_empty(), "explicit outer TLS roots required");
        anyhow::ensure!(!alpn.is_empty(), "outer ALPN list required");
        alpn_wire(alpn)?;
        if let Some(list) = &ech_config_list {
            anyhow::ensure!(!list.is_empty(), "required ECHConfigList is empty");
        }
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .map_err(|_| anyhow::anyhow!("explicit outer TLS roots refused"))?;
        let config = Arc::new(Config {
            verifier,
            alpn: alpn.to_vec(),
            ech_config_list,
            profile,
        });
        let probe = ServerName::try_from("outer.invalid").expect("static DNS name");
        Session::new(&config, &probe)
            .map_err(|error| anyhow::anyhow!("Chrome-class outer TLS setup: {error}"))?;
        Ok(Self { config })
    }

    /// The same immutable catalog entry used by every handshake clone.
    pub fn profile(&self) -> &'static aegis_chrome_profile::ChromeProfile {
        self.config.profile
    }

    pub fn ech_required(&self) -> bool {
        self.config.ech_config_list.is_some()
    }

    /// Identity of the shared prepared configuration.
    pub fn config_id(&self) -> *const () {
        Arc::as_ptr(&self.config).cast()
    }

    /// Run the handshake over `io`. Nothing is written to `io` before the
    /// ClientHello, and the returned stream has passed every outer check.
    pub async fn connect<IO>(
        &self,
        name: ServerName<'static>,
        io: IO,
    ) -> io::Result<ChromeTlsStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let session = Session::new(&self.config, &name)
            .map_err(|error| io::Error::other(format!("Chrome-class outer TLS setup: {error}")))?;
        let mut stream = ChromeTlsStream {
            session,
            io,
            pending: Vec::new(),
            offset: 0,
            eof: false,
            shutdown_sent: false,
            alpn: None,
            ech_status: rustls::client::EchStatus::NotOffered,
        };
        std::future::poll_fn(|cx| stream.poll_handshake(cx)).await?;
        Ok(stream)
    }
}

struct ContextOwner(NonNull<ssl::SSL_CTX>);
impl Drop for ContextOwner {
    fn drop(&mut self) {
        // SAFETY: this owner holds the SSL_CTX_new reference.
        unsafe { ssl::SSL_CTX_free(self.0.as_ptr()) }
    }
}

struct SslOwner(NonNull<ssl::SSL>);
impl Drop for SslOwner {
    fn drop(&mut self) {
        // SAFETY: this owner holds the SSL_new reference and both BIOs that
        // SSL_set_bio transferred to it.
        unsafe { ssl::SSL_free(self.0.as_ptr()) }
        #[cfg(test)]
        trace_drop("ssl_freed");
    }
}

/// Certificate-callback state. The Box keeps the shared ex_data pointer stable;
/// Cell permits the synchronous callback to write without borrowing the Box
/// mutably through a second alias. The SSL is always freed before this Box.
struct VerifyState {
    verifier: Arc<WebPkiServerVerifier>,
    name: ServerName<'static>,
    /// The relay presented a certificate (the callback ran).
    certificate_seen: Cell<bool>,
    failure: Cell<Option<Box<dyn std::error::Error + Send + Sync>>>,
}

#[cfg(test)]
impl Drop for VerifyState {
    fn drop(&mut self) {
        trace_drop("verify_dropped");
    }
}

/// One AWS-LC client session. Fields drop in order: the SSL (with its BIOs)
/// before its context and before the callback state it points to.
struct Session {
    ssl: SslOwner,
    _ctx: ContextOwner,
    verify: Box<VerifyState>,
    input: NonNull<ssl::BIO>,
    output: NonNull<ssl::BIO>,
    ech_required: bool,
    ech_grease: bool,
}

impl Session {
    fn new(config: &Config, name: &ServerName<'static>) -> anyhow::Result<Self> {
        ssl::init();
        let tls = &config.profile.tls;
        // SAFETY: every pointer below is checked for null before use and is
        // owned by ContextOwner/SslOwner from allocation on.
        unsafe {
            let ctx = ContextOwner(
                NonNull::new(ssl::SSL_CTX_new(ssl::TLS_method()))
                    .ok_or_else(|| anyhow::anyhow!("SSL_CTX_new failed"))?,
            );
            let c = ctx.0.as_ptr();
            anyhow::ensure!(
                ssl::SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION) == 1
                    && ssl::SSL_CTX_set_max_proto_version(c, TLS1_3_VERSION) == 1,
                "set TLS version range"
            );
            ssl::SSL_CTX_set_grease_enabled(c, flag(tls.grease));
            ssl::SSL_CTX_set_permute_extensions(c, flag(tls.permute_extensions));
            // Inherited environment variables never enable a key log.
            ssl::SSL_CTX_set_keylog_callback(c, None);
            let tls13 = CString::new(tls.tls13_cipher_string())?;
            anyhow::ensure!(
                ssl::SSL_CTX_set_ciphersuites(c, tls13.as_ptr()) == 1,
                "set TLS 1.3 cipher suites"
            );
            let tls12 = CString::new(tls.tls12_cipher_string())?;
            anyhow::ensure!(
                ssl::SSL_CTX_set_strict_cipher_list(c, tls12.as_ptr()) == 1,
                "set TLS 1.2 cipher suites"
            );
            let groups = CString::new(tls.groups_string())?;
            anyhow::ensure!(
                ssl::SSL_CTX_set1_groups_list(c, groups.as_ptr()) == 1,
                "set supported groups"
            );
            anyhow::ensure!(
                ssl::SSL_CTX_set_verify_algorithm_prefs(
                    c,
                    tls.signature_algorithms.as_ptr(),
                    tls.signature_algorithms.len(),
                ) == 1,
                "set signature algorithms"
            );
            if tls.ocsp_stapling {
                ssl::SSL_CTX_enable_ocsp_stapling(c);
            }
            if tls.signed_cert_timestamps {
                ssl::SSL_CTX_enable_signed_cert_timestamps(c);
            }
            if tls.cert_compression.iter().any(|name| name == "brotli") {
                anyhow::ensure!(
                    ssl::SSL_CTX_add_cert_compression_alg(
                        c,
                        ssl::TLSEXT_cert_compression_brotli as u16,
                        None,
                        Some(brotli_decompress),
                    ) == 1,
                    "enable brotli certificate decompression"
                );
            }
            add_opaque_extensions(c, &tls.opaque_extensions)?;
            let wire = alpn_wire(&config.alpn)?;
            // Returns 0 on success, unlike most of the API.
            anyhow::ensure!(
                ssl::SSL_CTX_set_alpn_protos(c, wire.as_ptr(), wire.len()) == 0,
                "set ALPN"
            );

            // Locals drop in reverse declaration order on every setup error.
            // Create callback state before SSL so SSL_free can never observe a
            // freed ex_data target, including when a later ECH/BIO step fails.
            let verify = Box::new(VerifyState {
                verifier: config.verifier.clone(),
                name: name.clone(),
                certificate_seen: Cell::new(false),
                failure: Cell::new(None),
            });
            let session = SslOwner(
                NonNull::new(ssl::SSL_new(c)).ok_or_else(|| anyhow::anyhow!("SSL_new failed"))?,
            );
            let s = session.0.as_ptr();
            anyhow::ensure!(
                ssl::SSL_set_ex_data(
                    s,
                    verify_index()?,
                    std::ptr::from_ref(verify.as_ref()).cast_mut().cast()
                ) == 1,
                "attach certificate verifier"
            );
            #[cfg(test)]
            trace_drop("ex_data_attached");
            ssl::SSL_set_custom_verify(s, SSL_VERIFY_PEER, Some(verify_peer));
            ssl::SSL_set_mode(s, ssl::SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER as u32);
            let mut ech_grease = false;
            if let Some(list) = &config.ech_config_list {
                anyhow::ensure!(
                    matches!(name, ServerName::DnsName(_)),
                    "required ECH needs a DNS server name"
                );
                anyhow::ensure!(
                    ssl::SSL_set1_ech_config_list(s, list.as_ptr(), list.len()) == 1,
                    "AWS-LC rejected the ECH config list"
                );
            } else if tls.ech_grease {
                ssl::SSL_set_enable_ech_grease(s, 1);
                ech_grease = true;
            }
            if tls.alps_new_codepoint && config.alpn.iter().any(|proto| proto == b"h2") {
                ssl::SSL_set_alps_use_new_codepoint(s, 1);
                let settings: [u8; 0] = [];
                anyhow::ensure!(
                    ssl::SSL_add_application_settings(
                        s,
                        b"h2".as_ptr(),
                        2,
                        settings.as_ptr(),
                        settings.len(),
                    ) == 1,
                    "enable ALPS for h2"
                );
            }
            // Chrome omits SNI for a literal IP; the certificate is still
            // verified against that IP by the callback.
            if let ServerName::DnsName(dns) = name {
                let host = CString::new(dns.as_ref())?;
                anyhow::ensure!(
                    ssl::SSL_set_tlsext_host_name(s, host.as_ptr()) == 1,
                    "set SNI"
                );
            }
            let input = NonNull::new(ssl::BIO_new(ssl::BIO_s_mem()))
                .ok_or_else(|| anyhow::anyhow!("allocate TLS input BIO"))?;
            let Some(output) = NonNull::new(ssl::BIO_new(ssl::BIO_s_mem())) else {
                ssl::BIO_free(input.as_ptr());
                anyhow::bail!("allocate TLS output BIO");
            };
            // An empty input BIO is "retry later", never EOF.
            ssl::BIO_ctrl(
                input.as_ptr(),
                ssl::BIO_C_SET_BUF_MEM_EOF_RETURN,
                -1,
                std::ptr::null_mut(),
            );
            // SSL_set_bio takes ownership of both references.
            ssl::SSL_set_bio(s, input.as_ptr(), output.as_ptr());
            ssl::SSL_set_connect_state(s);
            Ok(Self {
                ssl: session,
                _ctx: ctx,
                verify,
                input,
                output,
                ech_required: config.ech_config_list.is_some(),
                ech_grease,
            })
        }
    }

    fn ptr(&self) -> *mut ssl::SSL {
        self.ssl.0.as_ptr()
    }

    /// The handshake failed with `SSL_ERROR_SSL`. Read the reason on this
    /// thread, before any other AWS-LC call can replace it.
    fn refusal(&mut self) -> io::Error {
        if let Some(failure) = self.verify.failure.take() {
            return io::Error::new(io::ErrorKind::InvalidData, failure);
        }
        // SAFETY: the session is live; the error queue is this thread's.
        let reason = unsafe {
            let packed = ssl::ERR_peek_error();
            if packed == 0 {
                0
            } else {
                ssl::ERR_GET_REASON(packed as u32)
            }
        };
        if reason == SSL_R_ECH_REJECTED {
            // SAFETY: AWS-LC owns the returned buffer until the SSL is freed;
            // it is copied before this function returns.
            let retry_configs = unsafe {
                let mut data: *const u8 = std::ptr::null();
                let mut len = 0usize;
                ssl::SSL_get0_ech_retry_configs(self.ptr(), &mut data, &mut len);
                (!data.is_null() && len > 0).then(|| std::slice::from_raw_parts(data, len).to_vec())
            };
            return io::Error::new(
                io::ErrorKind::InvalidData,
                AuthenticatedEchRetry { retry_configs },
            );
        }
        if reason == SSL_AD_REASON_OFFSET + c_int::from(ALERT_HANDSHAKE_FAILURE)
            && !self.verify.certificate_seen.get()
        {
            // What a rustls relay with an Ed25519 outer key answers to a
            // ClientHello that offers no Ed25519 signature. Terminal and
            // named, never retried with another ClientHello.
            return io::Error::new(
                io::ErrorKind::InvalidData,
                RelayOuterKeyNotChromeCompatible::HandshakeFailureBeforeCertificate,
            );
        }
        if (SSL_AD_REASON_OFFSET..SSL_AD_REASON_OFFSET + 256).contains(&reason) {
            return io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::AlertReceived(rustls::AlertDescription::from(
                    (reason - SSL_AD_REASON_OFFSET) as u8,
                )),
            );
        }
        io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::General(format!("outer TLS handshake refused (reason {reason})")),
        )
    }
}

/// A Chrome-class outer TLS stream over `IO`. Ciphertext crosses the FFI
/// boundary through memory BIOs; `IO` stays an owned Rust stream, so a
/// protected relay socket keeps its guard.
pub struct ChromeTlsStream<IO> {
    session: Session,
    io: IO,
    pending: Vec<u8>,
    offset: usize,
    eof: bool,
    shutdown_sent: bool,
    alpn: Option<Vec<u8>>,
    ech_status: rustls::client::EchStatus,
}

// SAFETY: the SSL objects are reached only through `&mut self`; nothing else
// holds them. The callback state is owned by the same value.
unsafe impl<IO: Send> Send for ChromeTlsStream<IO> {}

impl<IO> ChromeTlsStream<IO> {
    pub fn get_ref(&self) -> &IO {
        &self.io
    }

    pub fn get_mut(&mut self) -> &mut IO {
        &mut self.io
    }

    /// The protocol the relay selected.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// The group actually selected by the authenticated peer, not the offer.
    pub fn negotiated_key_exchange_group(&self) -> Option<rustls::NamedGroup> {
        // SAFETY: the session is live and connect returns only after handshake.
        let group = unsafe { ssl::SSL_get_curve_id(self.session.ptr()) };
        (group != 0).then(|| rustls::NamedGroup::from(group))
    }

    /// Whether this completed handshake resumed a session.
    pub fn handshake_kind(&self) -> rustls::HandshakeKind {
        // SAFETY: the session is live and connect returns only after handshake.
        if unsafe { ssl::SSL_session_reused(self.session.ptr()) } == 1 {
            rustls::HandshakeKind::Resumed
        } else {
            rustls::HandshakeKind::Full
        }
    }

    /// The rustls vocabulary for the ECH outcome, so callers keep a single
    /// acceptance policy (`ech_policy::require_accepted_ech`).
    pub fn ech_status(&self) -> rustls::client::EchStatus {
        self.ech_status
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> ChromeTlsStream<IO> {
    fn error_code(&self, rc: c_int) -> c_int {
        // SAFETY: the session is live.
        unsafe { ssl::SSL_get_error(self.session.ptr(), rc) }
    }

    /// Write every buffered ciphertext byte to `io`.
    fn poll_output(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            while self.offset < self.pending.len() {
                let n =
                    ready!(Pin::new(&mut self.io).poll_write(cx, &self.pending[self.offset..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.offset += n;
            }
            self.pending.clear();
            self.offset = 0;
            // SAFETY: the output BIO is owned by the live session.
            let buffered = unsafe { ssl::BIO_pending(self.session.output.as_ptr()) };
            if buffered == 0 {
                return Poll::Ready(Ok(()));
            }
            self.pending.resize(buffered.min(IO_CHUNK), 0);
            // SAFETY: `pending` has exactly the requested writable length.
            let n = unsafe {
                ssl::BIO_read(
                    self.session.output.as_ptr(),
                    self.pending.as_mut_ptr().cast(),
                    self.pending.len() as c_int,
                )
            };
            if n <= 0 {
                return Poll::Ready(Err(io::Error::other("outer TLS output buffer failed")));
            }
            self.pending.truncate(n as usize);
        }
    }

    /// Read one chunk of ciphertext from `io` into the input BIO. EOF is the
    /// transport's, so it keeps `UnexpectedEof` like tokio-rustls.
    fn poll_input(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.eof {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        // SAFETY: the input BIO is owned by the live session.
        if unsafe { ssl::BIO_pending(self.session.input.as_ptr()) } > MAX_BUFFERED_CIPHERTEXT {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "outer TLS input exceeds its bound",
            )));
        }
        let mut bytes = [0u8; IO_CHUNK];
        let mut buf = ReadBuf::new(&mut bytes);
        ready!(Pin::new(&mut self.io).poll_read(cx, &mut buf))?;
        let filled = buf.filled();
        if filled.is_empty() {
            self.eof = true;
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        // SAFETY: `filled` is a valid initialized slice.
        let n = unsafe {
            ssl::BIO_write(
                self.session.input.as_ptr(),
                filled.as_ptr().cast(),
                filled.len() as c_int,
            )
        };
        if n as usize != filled.len() {
            return Poll::Ready(Err(io::Error::other("outer TLS input buffer failed")));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            ready!(self.poll_output(cx))?;
            // SAFETY: the error queue is per OS thread; clear it before the
            // call so a reason read below belongs to this session.
            let rc = unsafe {
                ssl::ERR_clear_error();
                ssl::SSL_do_handshake(self.session.ptr())
            };
            if rc == 1 {
                self.finish_handshake()?;
                return self.poll_output(cx);
            }
            match self.error_code(rc) {
                SSL_ERROR_WANT_READ => {
                    ready!(self.poll_output(cx))?;
                    ready!(self.poll_input(cx))?;
                }
                SSL_ERROR_WANT_WRITE => ready!(self.poll_output(cx))?,
                _ => {
                    let refusal = self.session.refusal();
                    // Send the alert AWS-LC queued, best effort.
                    let _ = self.poll_output(cx);
                    return Poll::Ready(Err(refusal));
                }
            }
        }
    }

    /// Checks after AWS-LC reports a finished handshake. The certificate
    /// callback already refused anything but TLS 1.3; this repeats it.
    fn finish_handshake(&mut self) -> io::Result<()> {
        let s = self.session.ptr();
        // SAFETY: the session is live; ALPN bytes are copied immediately.
        let (version, accepted, alpn) = unsafe {
            let mut data: *const u8 = std::ptr::null();
            let mut len: c_uint = 0;
            ssl::SSL_get0_alpn_selected(s, &mut data, &mut len);
            let alpn = (!data.is_null() && len > 0)
                .then(|| std::slice::from_raw_parts(data, len as usize).to_vec());
            (ssl::SSL_version(s), ssl::SSL_ech_accepted(s) == 1, alpn)
        };
        if version != c_int::from(TLS1_3_VERSION) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::PeerIncompatible(
                    rustls::PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig,
                ),
            ));
        }
        if self.session.ech_required && !accepted {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "required ECH was not accepted by the relay",
            ));
        }
        self.ech_status = if self.session.ech_required {
            rustls::client::EchStatus::Accepted
        } else if self.session.ech_grease {
            rustls::client::EchStatus::Grease
        } else {
            rustls::client::EchStatus::NotOffered
        };
        self.alpn = alpn;
        Ok(())
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for ChromeTlsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            // Make write progress (a KeyUpdate reply, a queued alert), but
            // never require a congested socket to drain before reading.
            if let Poll::Ready(Err(error)) = this.poll_output(cx) {
                return Poll::Ready(Err(error));
            }
            let out = buf.initialize_unfilled();
            let len = out.len().min(IO_CHUNK) as c_int;
            // SAFETY: `out` is initialized and at least `len` bytes long.
            let rc = unsafe {
                ssl::ERR_clear_error();
                ssl::SSL_read(this.session.ptr(), out.as_mut_ptr().cast(), len)
            };
            if rc > 0 {
                buf.advance(rc as usize);
                return Poll::Ready(Ok(()));
            }
            match this.error_code(rc) {
                SSL_ERROR_WANT_READ => ready!(this.poll_input(cx))?,
                SSL_ERROR_WANT_WRITE => ready!(this.poll_output(cx))?,
                SSL_ERROR_ZERO_RETURN => return Poll::Ready(Ok(())),
                _ => return Poll::Ready(Err(this.session.refusal())),
            }
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ChromeTlsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shutdown_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            ready!(this.poll_output(cx))?;
            let len = data.len().min(IO_CHUNK) as c_int;
            // SAFETY: `data` is at least `len` bytes long.
            let rc = unsafe {
                ssl::ERR_clear_error();
                ssl::SSL_write(this.session.ptr(), data.as_ptr().cast(), len)
            };
            if rc > 0 {
                if let Poll::Ready(Err(error)) = this.poll_output(cx) {
                    return Poll::Ready(Err(error));
                }
                return Poll::Ready(Ok(rc as usize));
            }
            match this.error_code(rc) {
                SSL_ERROR_WANT_READ => ready!(this.poll_input(cx))?,
                SSL_ERROR_WANT_WRITE => ready!(this.poll_output(cx))?,
                _ => return Poll::Ready(Err(this.session.refusal())),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_output(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_output(cx))?;
        if !this.shutdown_sent {
            // Both 0 and 1 mean our close_notify is queued. Do not wait for
            // the peer's: it may first answer our EOF.
            // SAFETY: the session is live.
            let rc = unsafe {
                ssl::ERR_clear_error();
                ssl::SSL_shutdown(this.session.ptr())
            };
            if rc < 0 {
                return Poll::Ready(Err(this.session.refusal()));
            }
            this.shutdown_sent = true;
        }
        ready!(this.poll_output(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

fn flag(enabled: bool) -> c_int {
    c_int::from(enabled)
}

fn alpn_wire(protocols: &[Vec<u8>]) -> anyhow::Result<Vec<u8>> {
    let mut wire = Vec::new();
    for proto in protocols {
        anyhow::ensure!(
            !proto.is_empty() && proto.len() <= u8::MAX as usize,
            "invalid ALPN protocol"
        );
        wire.push(proto.len() as u8);
        wire.extend_from_slice(proto);
    }
    Ok(wire)
}

fn verify_index() -> anyhow::Result<c_int> {
    static INDEX: OnceLock<c_int> = OnceLock::new();
    // SAFETY: registering an ex_data index has no other precondition.
    let index = *INDEX.get_or_init(|| unsafe {
        ssl::SSL_get_ex_new_index(0, std::ptr::null_mut(), std::ptr::null_mut(), None, None)
    });
    anyhow::ensure!(index >= 0, "allocate TLS ex_data index");
    Ok(index)
}

/// AWS-LC's certificate callback: TLS 1.3 only, then the explicit-root
/// WebPKI verifier against the dialed name, or against the ECH public name
/// when the relay rejected ECH (that handshake can only yield retry configs).
unsafe extern "C" fn verify_peer(
    session: *mut ssl::SSL,
    out_alert: *mut u8,
) -> ssl::ssl_verify_result_t {
    let invalid = ssl::ssl_verify_result_t_ssl_verify_invalid;
    let Ok(index) = verify_index() else {
        *out_alert = ALERT_INTERNAL_ERROR;
        return invalid;
    };
    let Some(state) = ssl::SSL_get_ex_data(session, index)
        .cast::<VerifyState>()
        .as_ref()
    else {
        *out_alert = ALERT_INTERNAL_ERROR;
        return invalid;
    };
    state.certificate_seen.set(true);
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        verify_chain(session, &state.verifier, &state.name)
    }));
    match outcome {
        Ok(Ok(())) => ssl::ssl_verify_result_t_ssl_verify_ok,
        Ok(Err((alert, error))) => {
            *out_alert = alert;
            state.failure.set(Some(error));
            invalid
        }
        Err(_) => {
            *out_alert = ALERT_INTERNAL_ERROR;
            state.failure.set(Some(Box::new(rustls::Error::General(
                "outer certificate verification panicked".into(),
            ))));
            invalid
        }
    }
}

type Refusal = (u8, Box<dyn std::error::Error + Send + Sync>);

unsafe fn verify_chain(
    session: *mut ssl::SSL,
    verifier: &WebPkiServerVerifier,
    dialed: &ServerName<'static>,
) -> Result<(), Refusal> {
    verify_chain_rustls(session, verifier, dialed)
        .map_err(|(alert, error)| (alert, error.into()))?;
    // The relay is authenticated. Its own key decides whether this
    // handshake can finish: Chrome-class TLS never offers Ed25519.
    let stack = ssl::SSL_get0_peer_certificates(session);
    let leaf = ssl::OPENSSL_sk_value(stack.cast(), 0).cast::<ssl::CRYPTO_BUFFER>();
    let der =
        std::slice::from_raw_parts(ssl::CRYPTO_BUFFER_data(leaf), ssl::CRYPTO_BUFFER_len(leaf));
    if crate::outer_tls_refusal::certificate_key_is_ed25519(der) {
        return Err((
            ALERT_UNSUPPORTED_CERTIFICATE,
            Box::new(RelayOuterKeyNotChromeCompatible::Ed25519Leaf),
        ));
    }
    Ok(())
}

unsafe fn verify_chain_rustls(
    session: *mut ssl::SSL,
    verifier: &WebPkiServerVerifier,
    dialed: &ServerName<'static>,
) -> Result<(), (u8, rustls::Error)> {
    if ssl::SSL_version(session) != c_int::from(TLS1_3_VERSION) {
        return Err((
            ALERT_PROTOCOL_VERSION,
            rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig,
            ),
        ));
    }
    let stack = ssl::SSL_get0_peer_certificates(session);
    let count = if stack.is_null() {
        0
    } else {
        ssl::OPENSSL_sk_num(stack.cast())
    };
    if count == 0 {
        return Err((
            ALERT_BAD_CERTIFICATE,
            rustls::Error::NoCertificatesPresented,
        ));
    }
    let mut chain = Vec::with_capacity(count);
    for i in 0..count {
        let buffer = ssl::OPENSSL_sk_value(stack.cast(), i).cast::<ssl::CRYPTO_BUFFER>();
        if buffer.is_null() {
            return Err((
                ALERT_BAD_CERTIFICATE,
                rustls::Error::NoCertificatesPresented,
            ));
        }
        let der = std::slice::from_raw_parts(
            ssl::CRYPTO_BUFFER_data(buffer),
            ssl::CRYPTO_BUFFER_len(buffer),
        );
        chain.push(CertificateDer::from(der.to_vec()));
    }
    let mut override_name: *const std::ffi::c_char = std::ptr::null();
    let mut override_len = 0usize;
    ssl::SSL_get0_ech_name_override(session, &mut override_name, &mut override_len);
    let public_name;
    let name = if override_name.is_null() || override_len == 0 {
        dialed
    } else {
        let bytes = std::slice::from_raw_parts(override_name.cast::<u8>(), override_len);
        public_name = std::str::from_utf8(bytes)
            .ok()
            .and_then(|name| ServerName::try_from(name.to_owned()).ok())
            .filter(|name| matches!(name, ServerName::DnsName(_)))
            .ok_or((
                ALERT_BAD_CERTIFICATE,
                rustls::Error::General("ECH public name is not a DNS name".into()),
            ))?;
        &public_name
    };
    verifier
        .verify_server_cert(&chain[0], &chain[1..], name, &[], UnixTime::now())
        .map(|_| ())
        .map_err(|error| (alert_for(&error), error))
}

fn alert_for(error: &rustls::Error) -> u8 {
    use rustls::CertificateError as C;
    match error {
        rustls::Error::InvalidCertificate(C::UnknownIssuer) => ALERT_UNKNOWN_CA,
        rustls::Error::InvalidCertificate(C::Expired | C::NotValidYet) => ALERT_CERTIFICATE_EXPIRED,
        rustls::Error::InvalidCertificate(C::Revoked) => ALERT_CERTIFICATE_REVOKED,
        rustls::Error::InvalidCertificate(C::BadEncoding) => ALERT_DECODE_ERROR,
        _ => ALERT_BAD_CERTIFICATE,
    }
}

#[cfg(test)]
thread_local! {
    /// Test-only fault injection inside the certificate decompression body.
    static INJECT_CERT_DECOMPRESS_PANIC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// AWS-LC calls this with a server-supplied compressed certificate before the
/// chain is verified. A panic must fail this handshake (0), never unwind into
/// C (undefined) or abort the whole process through the `extern "C"` frame.
unsafe extern "C" fn brotli_decompress(
    _ssl: *mut ssl::SSL,
    out: *mut *mut ssl::CRYPTO_BUFFER,
    uncompressed_len: usize,
    input: *const u8,
    input_len: usize,
) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: the caller's contract for this callback is forwarded as is.
        unsafe { brotli_decompress_body(out, uncompressed_len, input, input_len) }
    }))
    .unwrap_or(0)
}

unsafe fn brotli_decompress_body(
    out: *mut *mut ssl::CRYPTO_BUFFER,
    uncompressed_len: usize,
    input: *const u8,
    input_len: usize,
) -> c_int {
    #[cfg(test)]
    if INJECT_CERT_DECOMPRESS_PANIC.with(std::cell::Cell::get) {
        panic!("injected certificate decompression panic");
    }
    if out.is_null()
        || input.is_null()
        || uncompressed_len == 0
        || uncompressed_len > MAX_DECOMPRESSED_CERT_CHAIN
    {
        return 0;
    }
    let compressed = std::slice::from_raw_parts(input, input_len);
    let mut decoder = brotli::Decompressor::new(std::io::Cursor::new(compressed), 4096)
        .take((uncompressed_len as u64).saturating_add(1));
    let mut decompressed = Vec::with_capacity(uncompressed_len.min(64 * 1024));
    if decoder.read_to_end(&mut decompressed).is_err() || decompressed.len() != uncompressed_len {
        return 0;
    }
    let buffer = ssl::CRYPTO_BUFFER_new(
        decompressed.as_ptr(),
        decompressed.len(),
        std::ptr::null_mut(),
    );
    if buffer.is_null() {
        return 0;
    }
    *out = buffer;
    1
}

#[cfg(test)]
#[path = "chrome_outer_tls_tests.rs"]
mod tests;
