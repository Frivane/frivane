//! The `Trust::Verifier` certificate callback and client identity loading.

use std::ffi::c_long;
use std::ptr::NonNull;

use crate::verify::ClientIdentity;
use crate::Error;

const ALERT_BAD_CERTIFICATE: u8 = 42;
const ALERT_INTERNAL_ERROR: u8 = 80;

/// AWS-LC custom-verify callback. The verifier and name come from the
/// session state; a session without them, or whose state is already entered,
/// is refused, never trusted.
pub(crate) unsafe extern "C" fn verify_peer(
    ssl: *mut aws_lc_sys::SSL,
    out_alert: *mut u8,
) -> aws_lc_sys::ssl_verify_result_t {
    let invalid = aws_lc_sys::ssl_verify_result_t_ssl_verify_invalid;
    // SAFETY: AWS-LC calls this hook on a live `ssl` from inside an SSL call
    // made by the holder of the owning `Ssl`. The verifier is cloned out, so
    // application code runs after the state entry has ended.
    let Some((verifier, name)) =
        super::ex_data::with_state(ssl, |state| state.peer_verifier.clone()).flatten()
    else {
        *out_alert = ALERT_INTERNAL_ERROR;
        return invalid;
    };
    let stack = aws_lc_sys::SSL_get0_peer_certificates(ssl);
    let count = if stack.is_null() {
        0
    } else {
        aws_lc_sys::OPENSSL_sk_num(stack.cast())
    };
    let mut chain = Vec::with_capacity(count);
    for i in 0..count {
        let buffer =
            aws_lc_sys::OPENSSL_sk_value(stack.cast(), i).cast::<aws_lc_sys::CRYPTO_BUFFER>();
        if buffer.is_null() {
            *out_alert = ALERT_BAD_CERTIFICATE;
            return invalid;
        }
        chain.push(std::slice::from_raw_parts(
            aws_lc_sys::CRYPTO_BUFFER_data(buffer),
            aws_lc_sys::CRYPTO_BUFFER_len(buffer),
        ));
    }
    if chain.is_empty() {
        *out_alert = ALERT_BAD_CERTIFICATE;
        return invalid;
    }
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        verifier.verify(&chain, &name)
    })) {
        Ok(Ok(())) => aws_lc_sys::ssl_verify_result_t_ssl_verify_ok,
        Ok(Err(alert)) => {
            *out_alert = alert;
            invalid
        }
        Err(_) => {
            *out_alert = ALERT_INTERNAL_ERROR;
            invalid
        }
    }
}

/// Install the client certificate chain and key on `ctx`, and check that the
/// key matches the leaf.
///
/// # Safety
/// `ctx` must be a live context exclusively owned by the caller.
pub(crate) unsafe fn configure_identity(
    ctx: NonNull<aws_lc_sys::SSL_CTX>,
    identity: &ClientIdentity,
) -> Result<(), Error> {
    if identity.chain.is_empty() || identity.chain.iter().any(Vec::is_empty) {
        return Err(Error::Ssl("client certificate chain is empty"));
    }
    if let Some(signer) = &identity.external {
        if !identity.key.is_empty() {
            return Err(Error::Ssl("external identity must not carry a private key"));
        }
        return unsafe { super::external_key::install(ctx.as_ptr(), &identity.chain, signer) };
    }
    let length = c_long::try_from(identity.key.len()).map_err(|_| Error::Ssl("client key"))?;
    let mut input = identity.key.as_ptr();
    let key = aws_lc_sys::d2i_AutoPrivateKey(std::ptr::null_mut(), &mut input, length);
    if key.is_null() {
        return Err(Error::Ssl("parse client private key"));
    }
    let mut buffers = Vec::with_capacity(identity.chain.len());
    for der in &identity.chain {
        let buffer = aws_lc_sys::CRYPTO_BUFFER_new(der.as_ptr(), der.len(), std::ptr::null_mut());
        if buffer.is_null() {
            break;
        }
        buffers.push(buffer);
    }
    let complete = buffers.len() == identity.chain.len();
    let installed = complete
        && aws_lc_sys::SSL_CTX_set_chain_and_key(
            ctx.as_ptr(),
            buffers.as_ptr(),
            buffers.len(),
            key,
            std::ptr::null(),
        ) == 1;
    // The context took its own references.
    for buffer in buffers {
        aws_lc_sys::CRYPTO_BUFFER_free(buffer);
    }
    aws_lc_sys::EVP_PKEY_free(key);
    if !installed {
        return Err(Error::Ssl("install client certificate"));
    }
    if aws_lc_sys::SSL_CTX_check_private_key(ctx.as_ptr()) != 1 {
        return Err(Error::Ssl("client key does not match its certificate"));
    }
    Ok(())
}
