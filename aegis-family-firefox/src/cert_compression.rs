//! Bounded RFC 8879 decoders. The peer's size is checked before allocation;
//! both output and zstd's history window are capped, including for tiny bombs.

use aegis_browser_profile::CertCompression;
use std::io::{Cursor, Read};

pub const MAX_CERTIFICATE_SIZE: usize = 16 * 1024 * 1024;
const MAX_COMPRESSED_SIZE: usize = 16 * 1024 * 1024;
const MAX_ZSTD_WINDOW: u64 = 8 * 1024 * 1024;

pub fn decompress(
    method: CertCompression,
    input: &[u8],
    expected: usize,
) -> Result<Vec<u8>, &'static str> {
    if expected == 0
        || expected > MAX_CERTIFICATE_SIZE
        || input.is_empty()
        || input.len() > MAX_COMPRESSED_SIZE
    {
        return Err("certificate compression size exceeds bound");
    }
    let mut output = Vec::with_capacity(expected.min(64 * 1024));
    match method {
        CertCompression::Zlib => {
            let mut decoder = flate2::bufread::ZlibDecoder::new(input);
            bounded(&mut decoder, &mut output, expected)?;
            if !decoder.into_inner().is_empty() {
                return Err("trailing zlib certificate data");
            }
        }
        CertCompression::Brotli => {
            let mut decoder = brotli::Decompressor::new(Cursor::new(input), 4096);
            bounded(&mut decoder, &mut output, expected)?;
        }
        CertCompression::Zstd => {
            let mut remaining = input;
            // RFC 8878 permits concatenated frames. Each frame gets a bounded
            // window; the whole sequence shares one bounded output budget.
            while !remaining.is_empty() {
                let decoder = ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
                    remaining,
                    MAX_ZSTD_WINDOW,
                )
                .map_err(|_| "invalid or oversized zstd certificate window")?;
                let mut decoder = decoder;
                bounded(&mut decoder, &mut output, expected)?;
                if decoder
                    .decoder
                    .get_checksum_from_data()
                    .is_some_and(|checksum| {
                        decoder.decoder.get_calculated_checksum() != Some(checksum)
                    })
                {
                    return Err("zstd certificate checksum mismatch");
                }
                let rest = decoder.into_inner();
                if rest.len() >= remaining.len() {
                    return Err("zstd decoder made no progress");
                }
                remaining = rest;
            }
        }
    }
    if output.len() != expected {
        return Err("certificate decompressed length mismatch");
    }
    Ok(output)
}

fn bounded(
    reader: &mut impl Read,
    output: &mut Vec<u8>,
    expected: usize,
) -> Result<(), &'static str> {
    let budget = expected.saturating_sub(output.len()) + 1;
    reader
        .take(budget as u64)
        .read_to_end(output)
        .map_err(|_| "invalid compressed certificate")?;
    if output.len() > expected {
        return Err("certificate decompression exceeds declared size");
    }
    Ok(())
}

#[cfg(test)]
#[path = "cert_compression_tests.rs"]
mod tests;
