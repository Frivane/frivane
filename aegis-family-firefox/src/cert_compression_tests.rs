use super::*;

// A standard single-segment zstd frame with one raw block containing "hello".
const ZSTD_HELLO: &[u8] = &[
    0x28, 0xb5, 0x2f, 0xfd, 0x20, 5, 0x29, 0, 0, b'h', b'e', b'l', b'l', b'o',
];

#[test]
fn zstd_decodes_frames_and_checks_declared_size() {
    assert_eq!(
        decompress(CertCompression::Zstd, ZSTD_HELLO, 5).unwrap(),
        b"hello"
    );
    let twice = [ZSTD_HELLO, ZSTD_HELLO].concat();
    assert_eq!(
        decompress(CertCompression::Zstd, &twice, 10).unwrap(),
        b"hellohello"
    );
    for size in [0, 1, 4, 6, MAX_CERTIFICATE_SIZE + 1] {
        assert!(decompress(CertCompression::Zstd, ZSTD_HELLO, size).is_err());
    }
}

#[test]
fn zstd_rejects_truncation_trailing_garbage_and_large_window() {
    for len in 0..ZSTD_HELLO.len() {
        assert!(decompress(CertCompression::Zstd, &ZSTD_HELLO[..len], 5).is_err());
    }
    let mut garbage = ZSTD_HELLO.to_vec();
    garbage.push(0);
    assert!(decompress(CertCompression::Zstd, &garbage, 5).is_err());
    // Non-single-segment frame, window descriptor 0x90 requests 256 MiB.
    let oversized = [0x28, 0xb5, 0x2f, 0xfd, 0, 0x90, 1, 0, 0];
    assert!(decompress(CertCompression::Zstd, &oversized, 1).is_err());
}

#[test]
fn zlib_and_brotli_have_the_same_output_budget() {
    use std::io::Write;
    let data = vec![b'a'; 128 * 1024];
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    zlib.write_all(&data).unwrap();
    let zlib = zlib.finish().unwrap();
    let mut brotli = Vec::new();
    {
        let mut encoder = brotli::CompressorWriter::new(&mut brotli, 4096, 3, 22);
        encoder.write_all(&data).unwrap();
    }
    for (method, bytes) in [
        (CertCompression::Zlib, zlib),
        (CertCompression::Brotli, brotli),
    ] {
        assert_eq!(decompress(method, &bytes, data.len()).unwrap(), data);
        assert!(decompress(method, &bytes, 16).is_err());
    }
}

#[test]
fn zstd_checks_optional_frame_checksum_and_compressed_bomb() {
    let mut checked = ZSTD_HELLO.to_vec();
    checked[4] |= 4;
    // Low 32 bits of XXH64("hello", seed=0), little endian (RFC 8878).
    checked.extend_from_slice(&[0xa3, 0x6d, 0x9f, 0x88]);
    assert_eq!(
        decompress(CertCompression::Zstd, &checked, 5).unwrap(),
        b"hello"
    );
    checked[14] ^= 1;
    assert!(decompress(CertCompression::Zstd, &checked, 5).is_err());
    let data = vec![b'a'; 128 * 1024];
    let compressed = ruzstd::encoding::compress_to_vec(
        data.as_slice(),
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    assert!(compressed.len() < data.len() / 100);
    assert_eq!(
        decompress(CertCompression::Zstd, &compressed, data.len()).unwrap(),
        data
    );
    assert!(decompress(CertCompression::Zstd, &compressed, 32).is_err());
}
