//! RFC 8879 callbacks; only this module touches C buffers.
use super::*;
use aegis_browser_profile::CertCompression;

pub(super) unsafe fn register(ctx: *mut ssl::SSL_CTX, method: CertCompression) -> bool {
    let (id, callback): (_, unsafe extern "C" fn(_, _, _, _, _) -> _) = match method {
        CertCompression::Zlib => (1, zlib),
        CertCompression::Brotli => (2, brotli),
        CertCompression::Zstd => (3, zstd),
    };
    // SAFETY: caller supplies a live, exclusively configured SSL_CTX.
    unsafe { ssl::SSL_CTX_add_cert_compression_alg(ctx, id, None, Some(callback)) == 1 }
}

macro_rules! callback {
    ($name:ident, $method:ident) => {
        unsafe extern "C" fn $name(
            _ssl: *mut ssl::SSL,
            out: *mut *mut ssl::CRYPTO_BUFFER,
            expected: usize,
            input: *const u8,
            len: usize,
        ) -> c_int {
            if out.is_null()
                || input.is_null()
                || len == 0
                || len > crate::cert_compression::MAX_CERTIFICATE_SIZE
            {
                return 0;
            }
            // SAFETY: AWS-LC supplies valid output and input slots for this
            // synchronous callback. Never unwind across its C boundary.
            unsafe {
                *out = std::ptr::null_mut();
            }
            std::panic::catch_unwind(|| {
                // SAFETY: input is live for this callback; bounds checked above.
                let bytes = unsafe { std::slice::from_raw_parts(input, len) };
                let Ok(decoded) =
                    crate::cert_compression::decompress(CertCompression::$method, bytes, expected)
                else {
                    return 0;
                };
                // SAFETY: CRYPTO_BUFFER_new copies the live initialized bytes.
                let buffer = unsafe {
                    ssl::CRYPTO_BUFFER_new(decoded.as_ptr(), decoded.len(), std::ptr::null_mut())
                };
                if buffer.is_null() {
                    return 0;
                }
                // SAFETY: the output slot belongs to AWS-LC; transfer its buffer.
                unsafe {
                    *out = buffer;
                }
                1
            })
            .unwrap_or(0)
        }
    };
}
callback!(zlib, Zlib);
callback!(brotli, Brotli);
callback!(zstd, Zstd);

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    type Decoder = unsafe extern "C" fn(
        *mut ssl::SSL,
        *mut *mut ssl::CRYPTO_BUFFER,
        usize,
        *const u8,
        usize,
    ) -> c_int;
    #[test]
    fn registered_decoders_transfer_only_bounded_valid_buffers() {
        let raw = b"hello";
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(raw).unwrap();
        let zlib_data = encoder.finish().unwrap();
        let mut brotli_data = Vec::new();
        {
            let mut encoder = brotli::CompressorWriter::new(&mut brotli_data, 4096, 3, 22);
            encoder.write_all(raw).unwrap();
        }
        let zstd_data = vec![
            0x28, 0xb5, 0x2f, 0xfd, 0x20, 5, 0x29, 0, 0, b'h', b'e', b'l', b'l', b'o',
        ];
        for (decode, data) in [
            (zlib as Decoder, zlib_data),
            (brotli as Decoder, brotli_data),
            (zstd as Decoder, zstd_data),
        ] {
            for size in [
                0,
                4,
                5,
                6,
                crate::cert_compression::MAX_CERTIFICATE_SIZE + 1,
            ] {
                let mut out = std::ptr::null_mut();
                // SAFETY: the test lends valid input and output slots for the
                // synchronous callback, then frees every transferred buffer.
                unsafe {
                    let result = decode(
                        std::ptr::null_mut(),
                        &mut out,
                        size,
                        data.as_ptr(),
                        data.len(),
                    );
                    assert_eq!(result, c_int::from(size == 5));
                    if size == 5 {
                        assert!(!out.is_null());
                        assert_eq!(ssl::CRYPTO_BUFFER_len(out), 5);
                        assert_eq!(
                            std::slice::from_raw_parts(ssl::CRYPTO_BUFFER_data(out), 5),
                            raw
                        );
                        ssl::CRYPTO_BUFFER_free(out);
                    } else {
                        assert!(out.is_null());
                    }
                }
            }
        }
    }
}
