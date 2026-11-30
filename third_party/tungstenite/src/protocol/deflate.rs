//! One-shot permessage-deflate, RFC 7692, with no context takeover.
//!
//! Each message is its own raw deflate block. The four-byte sync-flush trailer
//! `00 00 ff ff` is removed on send and restored before inflate, which is how
//! Chrome and LiveKit 1.13.9 frame a message when both sides negotiated
//! `server_no_context_takeover` and `client_no_context_takeover`.

use flate2::{Compress, Decompress, FlushCompress, FlushDecompress, Status};

const TRAILER: [u8; 4] = [0x00, 0x00, 0xff, 0xff];

pub(super) fn deflate_message(data: &[u8]) -> Result<Vec<u8>, ()> {
    let mut compressor = Compress::new(flate2::Compression::fast(), false);
    let mut output = Vec::new();
    let mut input = data;
    loop {
        let spare = input.len().saturating_add(64).max(32);
        output.reserve(spare);
        let before = compressor.total_in();
        let before_len = output.len();
        let status = compressor
            .compress_vec(input, &mut output, FlushCompress::Sync)
            .map_err(|_| ())?;
        let consumed = (compressor.total_in() - before) as usize;
        let produced = output.len() - before_len;
        if consumed > input.len() || (consumed == 0 && produced == 0) {
            return Err(());
        }
        input = &input[consumed..];
        match status {
            Status::Ok | Status::StreamEnd if input.is_empty() => break,
            Status::Ok | Status::BufError => {}
            _ => return Err(()),
        }
    }
    if output.len() < TRAILER.len() || output[output.len() - TRAILER.len()..] != TRAILER {
        return Err(());
    }
    output.truncate(output.len() - TRAILER.len());
    Ok(output)
}

pub(super) fn inflate_message(data: &[u8], limit: usize) -> Result<Vec<u8>, ()> {
    let mut source = Vec::with_capacity(data.len() + TRAILER.len());
    source.extend_from_slice(data);
    source.extend_from_slice(&TRAILER);
    let mut decompressor = Decompress::new(false);
    let mut output = Vec::new();
    let mut input = source.as_slice();
    loop {
        if output.len() > limit {
            return Err(());
        }
        let room = 256
            .max(input.len().saturating_mul(2))
            .min(limit.saturating_sub(output.len()).max(1));
        output.reserve(room);
        let before_in = decompressor.total_in();
        let before_out = decompressor.total_out();
        let status = decompressor
            .decompress_vec(input, &mut output, FlushDecompress::Sync)
            .map_err(|_| ())?;
        let consumed = (decompressor.total_in() - before_in) as usize;
        let produced = (decompressor.total_out() - before_out) as usize;
        if consumed > input.len() || output.len() > limit {
            return Err(());
        }
        input = &input[consumed..];
        // A full output buffer can consume the whole frame before the inflater
        // has emitted the rest. Keep going while bytes come out, including a
        // follow-up call with no input. Stop only when an empty input produces
        // nothing, or the stream ends.
        match status {
            Status::StreamEnd => return Ok(output),
            Status::Ok | Status::BufError if produced > 0 => {}
            Status::Ok | Status::BufError if input.is_empty() => return Ok(output),
            _ => return Err(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_signal_bytes_roundtrip_without_the_sync_trailer() {
        for sample in [b"".as_slice(), b"hello", b"\0\xff binary signal"] {
            let compressed = deflate_message(sample).expect("deflate");
            assert!(
                compressed.len() < 4 || compressed[compressed.len() - 4..] != TRAILER,
                "trailer stays off the wire"
            );
            let plain = inflate_message(&compressed, 64).expect("inflate");
            assert_eq!(plain, sample);
        }
        assert!(inflate_message(&[0xff, 0xff], 64).is_err());
    }
}
