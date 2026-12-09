//! zlib certificate decompression (RFC 8879 algorithm 1), which Safari
//! advertises.
//!
//! Advertising `compress_certificate` without a working decompressor would
//! break every server that compresses, so the decompressor is real. It is
//! bounded: a hostile server cannot force more than
//! [`MAX_DECOMPRESSED_CERT_CHAIN`] bytes, and the output must be exactly the
//! length the server announced. The AWS-LC callback wrapper belongs to the
//! apply module; this function is the pure part it calls.

use std::fmt;
use std::io::Read;

/// RFC 8879 code point for zlib.
pub const ZLIB: u16 = 1;

/// Upper bound on a decompressed certificate chain, the same bound the
/// brotli path uses.
pub const MAX_DECOMPRESSED_CERT_CHAIN: usize = 16 * 1024 * 1024;

/// The compressed certificate was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertDecompressError {
    /// The announced length is zero or above the bound.
    BadLength,
    /// The zlib stream is invalid or truncated.
    Corrupt,
    /// The stream decompressed to a length other than the announced one.
    LengthMismatch,
}

impl fmt::Display for CertDecompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            CertDecompressError::BadLength => "announced certificate length out of bounds",
            CertDecompressError::Corrupt => "invalid zlib certificate stream",
            CertDecompressError::LengthMismatch => {
                "certificate length differs from the announced one"
            }
        };
        f.write_str(text)
    }
}

impl std::error::Error for CertDecompressError {}

/// Decompress an RFC 1950 zlib stream that must yield exactly
/// `uncompressed_len` bytes.
pub fn zlib_decompress(
    input: &[u8],
    uncompressed_len: usize,
) -> Result<Vec<u8>, CertDecompressError> {
    if uncompressed_len == 0 || uncompressed_len > MAX_DECOMPRESSED_CERT_CHAIN {
        return Err(CertDecompressError::BadLength);
    }
    let limit = (uncompressed_len as u64).saturating_add(1);
    let mut decoder = flate2::read::ZlibDecoder::new(input).take(limit);
    let mut out = Vec::with_capacity(uncompressed_len.min(64 * 1024));
    decoder
        .read_to_end(&mut out)
        .map_err(|_| CertDecompressError::Corrupt)?;
    if out.len() != uncompressed_len {
        return Err(CertDecompressError::LengthMismatch);
    }
    Ok(out)
}
