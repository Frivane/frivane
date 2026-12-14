//! Cipher-suite configuration for the Chrome-like QUIC ClientHello.
//!
//! QUIC is TLS 1.3 only (RFC 9001 §4.2), so unlike the TCP profile there is no
//! TLS 1.2 cipher list — only the three TLS 1.3 suites, in Chrome's order.

use std::ffi::CString;
use std::ptr::NonNull;

use crate::Error;

/// # Safety
/// `ctx` must be a valid `SSL_CTX*`.
pub unsafe fn configure(
    ctx: NonNull<aws_lc_sys::SSL_CTX>,
    profile: &aegis_chrome_profile::ChromeProfile,
) -> Result<(), Error> {
    let suites =
        CString::new(profile.quic.tls13_cipher_string()).expect("TLS 1.3 cipher list has no NUL");
    if aws_lc_sys::SSL_CTX_set_ciphersuites(ctx.as_ptr(), suites.as_ptr()) != 1 {
        return Err(Error::Ssl("set Chrome TLS 1.3 cipher suites"));
    }
    // Chrome with hardware AES on every CPU. The suites above are AES-first,
    // BoringSSL's order with hardware AES (ssl_cipher.cc,
    // ssl_create_default_tls13_cipher_list); the GREASE ECH AEAD follows the
    // same CPU check (encrypted_client_hello.cc, setup_ech_grease). Without the
    // override a CPU without AES declared ChaCha20 next to an AES-first list.
    // AWS-LC declares the setter only for C++; the vendored crate exports it
    // with C linkage (third_party/aws-lc-sys/AEGIS-PATCH.md, AEGIS-PATCH-5).
    extern "C" {
        fn AEGIS_SSL_CTX_set_aes_hw_override(
            ctx: *mut aws_lc_sys::SSL_CTX,
            value: std::ffi::c_int,
        ) -> std::ffi::c_int;
    }
    if AEGIS_SSL_CTX_set_aes_hw_override(ctx.as_ptr(), 1) != 1 {
        return Err(Error::Ssl("set AES-hardware override"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn suite_order_matches_the_profile() {
        let order = &aegis_chrome_profile::chrome_stable().quic.tls13_ciphers;
        assert_eq!(
            order.as_slice(),
            [
                "TLS_AES_128_GCM_SHA256",
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256"
            ]
        );
    }
}
