//! zlib certificate decompression: exact length, bounded, corrupt input refused.
use std::io::Write;

use aegis_family_safari::cert_compression::{
    zlib_decompress, CertDecompressError, MAX_DECOMPRESSED_CERT_CHAIN,
};

fn compress(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn round_trip_with_the_announced_length() {
    let chain: Vec<u8> = (0..5000u32).map(|i| (i * 7 % 251) as u8).collect();
    let packed = compress(&chain);
    assert_eq!(zlib_decompress(&packed, chain.len()), Ok(chain));
}

#[test]
fn a_different_length_is_refused() {
    let packed = compress(b"certificate");
    assert_eq!(
        zlib_decompress(&packed, 10),
        Err(CertDecompressError::LengthMismatch)
    );
    assert_eq!(
        zlib_decompress(&packed, 12),
        Err(CertDecompressError::LengthMismatch)
    );
}

#[test]
fn bounds_and_corruption_are_refused() {
    let packed = compress(b"certificate");
    assert_eq!(
        zlib_decompress(&packed, 0),
        Err(CertDecompressError::BadLength)
    );
    assert_eq!(
        zlib_decompress(&packed, MAX_DECOMPRESSED_CERT_CHAIN + 1),
        Err(CertDecompressError::BadLength)
    );
    assert!(zlib_decompress(&packed[..packed.len() / 2], 11).is_err());
    assert!(zlib_decompress(b"not zlib at all", 11).is_err());
}

/// A small stream that inflates far beyond the announced length stops at
/// the announced length plus one byte.
#[test]
fn an_inflation_bomb_stops_at_the_announced_length() {
    let packed = compress(&vec![0u8; 8 * 1024 * 1024]);
    assert!(packed.len() < 64 * 1024);
    assert_eq!(
        zlib_decompress(&packed, 4096),
        Err(CertDecompressError::LengthMismatch)
    );
}
