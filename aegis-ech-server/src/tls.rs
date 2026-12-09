use crate::identity::{Pem, ServerContext};
use crate::native::{success, Context};
use crate::{keyring, stream::TlsStream};
use anyhow::{ensure, Result};
use aws_lc_sys as ssl;
use std::ffi::{c_int, c_void};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncWrite};

struct State {
    digest: [u8; 32],
    context: Arc<ServerContext>,
}

/// Snapshot reload happens before each handshake on a blocking worker. Existing
/// TLS sessions retain their own immutable context across key rotation.
#[derive(Clone)]
pub struct Acceptor {
    state: Arc<Mutex<State>>,
    key_file: PathBuf,
    public_name: String,
    cert: PathBuf,
    key: PathBuf,
    public_cert: PathBuf,
    public_key: PathBuf,
}

impl Acceptor {
    pub fn new(
        cert: &Path,
        key: &Path,
        public_cert: &Path,
        public_key: &Path,
        key_file: &Path,
        public_name: &str,
    ) -> Result<Self> {
        let (keys, digest, _) = keyring::load(key_file, public_name)?;
        let inner = Pem::read(cert, key)?;
        let public = Pem::read(public_cert, public_key)?;
        let digest = context_digest(digest, &inner, &public);
        let context = Arc::new(context(&inner, &public, public_name, &keys)?);
        Ok(Self {
            state: Arc::new(Mutex::new(State { digest, context })),
            key_file: key_file.into(),
            public_name: public_name.into(),
            cert: cert.into(),
            key: key.into(),
            public_cert: public_cert.into(),
            public_key: public_key.into(),
        })
    }

    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(&self, io: S) -> Result<TlsStream<S>> {
        let this = self.clone();
        let context = tokio::task::spawn_blocking(move || this.reload()).await??;
        let mut stream = TlsStream::new(io, context)?;
        stream.handshake().await?;
        ensure!(
            stream.ech_accepted(),
            "required server ECH was not accepted"
        );
        Ok(stream)
    }

    fn reload(&self) -> Result<Arc<ServerContext>> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("ECH context lock failed"))?;
        let (keys, digest, _) = keyring::load(&self.key_file, &self.public_name)?;
        let inner = Pem::read(&self.cert, &self.key)?;
        let public = Pem::read(&self.public_cert, &self.public_key)?;
        let digest = context_digest(digest, &inner, &public);
        if state.digest != digest {
            let context = Arc::new(context(&inner, &public, &self.public_name, &keys)?);
            *state = State { digest, context };
        }
        Ok(state.context.clone())
    }
}

fn context_digest(ech: [u8; 32], inner: &Pem, public: &Pem) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(ech);
    for pem in [inner, public] {
        digest.update(Sha256::digest(&pem.cert));
        digest.update(Sha256::digest(&pem.key));
    }
    digest.finalize().into()
}

fn context(
    inner: &Pem,
    public: &Pem,
    public_name: &str,
    keys: &crate::native::Keys,
) -> Result<ServerContext> {
    // SAFETY: all inputs remain live through native copying; owners release temporary references.
    unsafe {
        let ctx = Context::new(ssl::SSL_CTX_new(ssl::TLS_method()))?;
        success(ssl::SSL_CTX_set_min_proto_version(ctx.ptr(), 0x0304))?;
        success(ssl::SSL_CTX_set_max_proto_version(ctx.ptr(), 0x0304))?;
        // Disable tickets and cache: every connection must decrypt ECH against the active keyset.
        success(ssl::SSL_CTX_set_num_tickets(ctx.ptr(), 0))?;
        ssl::SSL_CTX_set_session_cache_mode(ctx.ptr(), ssl::SSL_SESS_CACHE_OFF as _);
        ssl::SSL_CTX_set_keylog_callback(ctx.ptr(), None);
        success(ssl::SSL_CTX_set1_ech_keys(ctx.ptr(), keys.ptr()))?;
        ssl::SSL_CTX_set_alpn_select_cb(ctx.ptr(), Some(select_alpn), std::ptr::null_mut());
        ServerContext::new(ctx, inner, public, public_name)
    }
}

unsafe extern "C" fn select_alpn(
    _session: *mut ssl::SSL,
    output: *mut *const u8,
    output_length: *mut u8,
    input: *const u8,
    input_length: u32,
    _argument: *mut c_void,
) -> c_int {
    if input.is_null() || output.is_null() || output_length.is_null() {
        return ssl::SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    // SAFETY: AWS-LC supplies the input span and writable output pointers for this callback.
    let offered = unsafe { std::slice::from_raw_parts(input, input_length as usize) };
    for preferred in [b"h2".as_slice(), b"http/1.1".as_slice()] {
        let mut rest = offered;
        while let Some((&length, bytes)) = rest.split_first() {
            let length = length as usize;
            if length == 0 || bytes.len() < length {
                return ssl::SSL_TLSEXT_ERR_ALERT_FATAL;
            }
            if &bytes[..length] == preferred {
                // SAFETY: preferred points to static bytes and is shorter than 256 bytes.
                unsafe {
                    *output = preferred.as_ptr();
                    *output_length = preferred.len() as u8;
                }
                return ssl::SSL_TLSEXT_ERR_OK;
            }
            rest = &bytes[length..];
        }
    }
    ssl::SSL_TLSEXT_ERR_NOACK
}
