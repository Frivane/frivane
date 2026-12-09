//! Client certificate whose private key stays outside this process (Android
//! Keystore). The ClientHello is unchanged: the certificate is sent only if
//! the peer asks for one. Ported from the Android client so the shared
//! Chrome-class connector keeps one implementation.

use super::{ChromeOuterConnector, Config, Session};
use aws_lc_sys as ssl;
use rustls::pki_types::{CertificateDer, ServerName};
use std::sync::Arc;
use std::task::Waker;

pub(super) struct ExternalIdentity {
    chain: Vec<Vec<u8>>,
    signer: Arc<dyn aegis_quic_boring::ExternalSigner>,
}

impl ChromeOuterConnector {
    /// [`Self::new_for_profile_selection`] plus a client certificate signed by `signer`. A signer
    /// that does not match the leaf fails here, before any socket exists.
    pub fn with_external_identity(
        roots: rustls::RootCertStore,
        alpn: &[Vec<u8>],
        ech_config_list: Option<Vec<u8>>,
        certs: &[CertificateDer<'static>],
        signer: Arc<dyn aegis_quic_boring::ExternalSigner>,
        selected_id: Option<&str>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(!certs.is_empty(), "external client certificate absent");
        let connector = Self::new_for_profile_selection(roots, alpn, ech_config_list, selected_id)?;
        let config = Arc::new(Config {
            #[cfg(feature = "browser-family-firefox")]
            firefox: None,
            verifier: connector.config.verifier.clone(),
            alpn: connector.config.alpn.clone(),
            ech_config_list: connector.config.ech_config_list.clone(),
            profile: connector.config.profile,
            external: Some(ExternalIdentity {
                chain: certs.iter().map(|cert| cert.as_ref().to_vec()).collect(),
                signer,
            }),
        });
        let probe = ServerName::try_from("outer.invalid").expect("static DNS name");
        Session::new(&config, &probe)
            .map_err(|error| anyhow::anyhow!("Chrome-class outer TLS setup: {error}"))?;
        Ok(Self { config })
    }
}

/// Install the chain and the signer's key method on a context.
///
/// # Safety
/// `ctx` must be a live context exclusively owned by the caller.
pub(super) unsafe fn install(ctx: *mut ssl::SSL_CTX, config: &Config) -> anyhow::Result<()> {
    if let Some(identity) = &config.external {
        unsafe {
            aegis_quic_boring::install_external_identity(ctx, &identity.chain, &identity.signer)
        }
        .map_err(|error| anyhow::anyhow!("external client identity: {error}"))?;
    }
    Ok(())
}

/// Record the signer for `s`; the callback finds it by the SSL pointer.
///
/// # Safety
/// `s` must be live; [`detach`] runs before `SSL_free`.
pub(super) unsafe fn attach(s: *mut ssl::SSL, config: &Config) {
    if let Some(identity) = &config.external {
        unsafe { aegis_quic_boring::attach_signer(s, identity.signer.clone()) };
    }
}

/// Drop any signer recorded for `s`. Safe if none was attached.
///
/// # Safety
/// `s` must still be allocated.
pub(super) unsafe fn detach(s: *mut ssl::SSL) {
    unsafe { aegis_quic_boring::detach_signer(s) };
}

/// Binds the task waker for one `SSL_do_handshake` call. The signer clones
/// it before returning; drop clears it, also when the handshake panics.
pub(super) struct HandshakeWaker;

impl HandshakeWaker {
    pub(super) fn bind(waker: &Waker) -> Self {
        aegis_quic_boring::bind_handshake_waker(Some(waker));
        Self
    }
}

impl Drop for HandshakeWaker {
    fn drop(&mut self) {
        aegis_quic_boring::bind_handshake_waker(None);
    }
}
