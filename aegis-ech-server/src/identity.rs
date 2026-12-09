//! Each TLS session gets exactly one identity, selected after ECH processing.
use crate::native::{success, Buffer, Context, Private};
use anyhow::{ensure, Context as _, Result};
use aws_lc_sys as ssl;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::ffi::{c_int, c_void};
use std::path::Path;

pub(crate) struct Pem {
    pub(crate) cert: Vec<u8>,
    pub(crate) key: zeroize::Zeroizing<Vec<u8>>,
}

impl Pem {
    pub(crate) fn read(cert: &Path, key: &Path) -> Result<Self> {
        use std::io::Read;
        let mut pem = Vec::new();
        std::fs::File::open(cert)?
            .take(1024 * 1024 + 1)
            .read_to_end(&mut pem)?;
        ensure!(
            pem.len() <= 1024 * 1024,
            "ECH TLS certificate chain exceeds limit"
        );
        let private = aegis_core::secret_file::read_config(key, 1024 * 1024)
            .context("ECH TLS private key access rejected")?;
        Ok(Self {
            cert: pem,
            key: private,
        })
    }
}

struct Identity {
    chain: Vec<Buffer>,
    private: Private,
}

impl Identity {
    fn parse(pem: &Pem, public_name: Option<&str>) -> Result<Self> {
        let certs = CertificateDer::pem_slice_iter(&pem.cert).collect::<Result<Vec<_>, _>>()?;
        ensure!(!certs.is_empty(), "empty ECH TLS certificate chain");
        if let Some(name) = public_name {
            crate::public_identity::validate(&certs[0], name)?;
        }
        let private = PrivateKeyDer::from_pem_slice(&pem.key)
            .map_err(|_| anyhow::anyhow!("invalid ECH TLS private key"))?;
        // SAFETY: bounded DER input and live buffers; setters retain native references.
        unsafe {
            let der = private.secret_der();
            let mut cbs = std::mem::MaybeUninit::uninit();
            ssl::CBS_init(cbs.as_mut_ptr(), der.as_ptr(), der.len());
            let mut cbs = cbs.assume_init();
            let private = Private::new(ssl::EVP_parse_private_key(&mut cbs))?;
            let chain = certs
                .iter()
                .map(|cert| {
                    Buffer::new(ssl::CRYPTO_BUFFER_new(
                        cert.as_ptr(),
                        cert.len(),
                        std::ptr::null_mut(),
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            let identity = Self { chain, private };
            // Validate the pair in a disposable context. The published context has
            // no default certificate or alternative key-type slot to fall back to.
            let validation = Context::new(ssl::SSL_CTX_new(ssl::TLS_method()))?;
            let pointers = identity.chain.iter().map(Buffer::ptr).collect::<Vec<_>>();
            success(ssl::SSL_CTX_set_chain_and_key(
                validation.ptr(),
                pointers.as_ptr(),
                pointers.len(),
                identity.private.ptr(),
                std::ptr::null(),
            ))?;
            success(ssl::SSL_CTX_check_private_key(validation.ptr()))?;
            Ok(identity)
        }
    }
}

struct Identities {
    inner: Identity,
    public: Identity,
}

pub(crate) struct ServerContext {
    native: Context,
    // The box address is stable across moves. Drop the native context before its
    // callback argument. TlsStream also drops SSL before releasing this owner.
    _identities: Box<Identities>,
}

// Identities and SSL_CTX are immutable after publication. Only session-local SSL
// is changed by the callback, under TlsStream's exclusive borrow.
unsafe impl Send for ServerContext {}
unsafe impl Sync for ServerContext {}

impl ServerContext {
    pub(crate) fn new(native: Context, inner: &Pem, public: &Pem, name: &str) -> Result<Self> {
        let identities = Box::new(Identities {
            inner: Identity::parse(inner, None)?,
            public: Identity::parse(public, Some(name))?,
        });
        // SAFETY: the owner keeps the immutable box alive through every SSL and
        // SSL_CTX referencing its callback; it never replaces the boxed value.
        unsafe {
            ssl::SSL_CTX_set_cert_cb(
                native.ptr(),
                Some(select),
                std::ptr::from_ref(identities.as_ref()).cast_mut().cast(),
            );
        }
        Ok(Self {
            native,
            _identities: identities,
        })
    }

    pub(crate) fn ptr(&self) -> *mut ssl::SSL_CTX {
        self.native.ptr()
    }
}

unsafe extern "C" fn select(session: *mut ssl::SSL, argument: *mut c_void) -> c_int {
    if session.is_null() || argument.is_null() {
        return 0;
    }
    // SAFETY: AWS-LC invokes cert_cb after ECH decryption and extension processing
    // (handshake_server.cc do_read_client_hello_after_ech -> do_select_certificate),
    // before Certificate. The argument is immutable and owned by ServerContext.
    unsafe {
        let identities = &*argument.cast::<Identities>();
        let identity = if ssl::SSL_ech_accepted(session) == 1 {
            &identities.inner
        } else {
            &identities.public
        };
        let pointers = identity.chain.iter().map(Buffer::ptr).collect::<Vec<_>>();
        // SSL_new inherited no certificates; this is the only installed identity.
        // Do not call SSL_certs_clear: this AWS-LC version leaves its slot index
        // at -1, which makes the subsequent chain setter reject the session.
        ssl::SSL_set_chain_and_key(
            session,
            pointers.as_ptr(),
            pointers.len(),
            identity.private.ptr(),
            std::ptr::null(),
        )
    }
}
