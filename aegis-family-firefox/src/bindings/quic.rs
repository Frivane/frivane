//! QUIC setup at the same owned FFI boundary as the TCP settings.
use super::{ssl, PreparedContext};

impl PreparedContext {
    /// Register the existing driver's static hook table and verifier. Neither
    /// callback borrows the context: per-session state belongs to the driver.
    pub fn enable_quic(
        &mut self,
        method: &'static ssl::SSL_QUIC_METHOD,
        verify: unsafe extern "C" fn(*mut ssl::SSL, *mut u8) -> ssl::ssl_verify_result_t,
    ) -> Result<(), &'static str> {
        // SAFETY: this exclusively owns a live context. The hook table has
        // static lifetime; AWS-LC calls it with its documented live SSL state.
        unsafe {
            if ssl::SSL_CTX_set_quic_method(self.as_ptr(), method) != 1 {
                return Err("Firefox QUIC method refused");
            }
            ssl::SSL_CTX_set_custom_verify(self.as_ptr(), ssl::SSL_VERIFY_PEER, Some(verify));
        }
        Ok(())
    }
}

pub(crate) fn random_version() -> Result<u32, &'static str> {
    let mut bytes = [0; 4];
    // SAFETY: the output is a valid, exclusively borrowed four-byte buffer.
    if unsafe { ssl::RAND_bytes(bytes.as_mut_ptr(), bytes.len()) } != 1 {
        return Err("QUIC version entropy unavailable");
    }
    Ok((u32::from_be_bytes(bytes) & 0xf0f0_f0f0) | 0x0a0a_0a0a)
}
