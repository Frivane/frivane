use anyhow::{ensure, Result};
use aws_lc_sys as ssl;
use std::ptr::NonNull;

macro_rules! owner {
    ($name:ident, $ty:ty, $free:path) => {
        pub(crate) struct $name(NonNull<$ty>);
        impl $name {
            pub(crate) fn new(pointer: *mut $ty) -> Result<Self> {
                Ok(Self(
                    NonNull::new(pointer)
                        .ok_or_else(|| anyhow::anyhow!("ECH allocation failed"))?,
                ))
            }
            pub(crate) fn ptr(&self) -> *mut $ty {
                self.0.as_ptr()
            }
        }
        impl Drop for $name {
            fn drop(&mut self) {
                // SAFETY: this guard exclusively owns the native allocation.
                unsafe {
                    $free(self.ptr());
                }
            }
        }
    };
}
owner!(Hpke, ssl::EVP_HPKE_KEY, ssl::EVP_HPKE_KEY_free);
owner!(Keys, ssl::SSL_ECH_KEYS, ssl::SSL_ECH_KEYS_free);
owner!(Context, ssl::SSL_CTX, ssl::SSL_CTX_free);
owner!(Session, ssl::SSL, ssl::SSL_free);
owner!(Private, ssl::EVP_PKEY, ssl::EVP_PKEY_free);
owner!(Bio, ssl::BIO, ssl::BIO_free);

pub(crate) fn success(value: i32) -> Result<()> {
    ensure!(value == 1, "ECH cryptographic operation failed");
    Ok(())
}
owner!(Buffer, ssl::CRYPTO_BUFFER, ssl::CRYPTO_BUFFER_free);

// SSL_CTX is immutable after publication; AWS-LC permits concurrent SSL_new.
unsafe impl Send for Context {}
unsafe impl Sync for Context {}
