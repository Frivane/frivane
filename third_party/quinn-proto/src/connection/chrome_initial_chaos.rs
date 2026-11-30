//! AEGIS frame-budget implementation; permutations draw from a CSPRNG.
use super::{plan, Encoded};
use crate::{coding::BufMutExt, frame::Crypto, VarInt};
use rand::{seq::SliceRandom, CryptoRng, Rng, RngExt};

enum Piece {
    Crypto(Crypto),
    Ping,
    Padding(usize),
}

fn cost(frames: &[Crypto]) -> usize {
    frames
        .iter()
        .map(|f| f.data.len() + plan::header(f.offset as usize, f.data.len()))
        .sum()
}

fn split<R: Rng + CryptoRng>(
    frames: &mut Vec<Crypto>,
    cap: usize,
    rng: &mut R,
) -> Result<usize, ()> {
    let used = cost(frames);
    if used > cap || frames.is_empty() {
        return Err(());
    }
    let mut padding = cap - used;
    let end = frames
        .iter()
        .map(|f| f.offset as usize + f.data.len())
        .max()
        .ok_or(())?;
    let start = frames.iter().map(|f| f.offset as usize).min().ok_or(())?;
    let threshold = plan::header(end, end - start);
    if padding < threshold {
        return Ok(padding);
    }
    // Target number of extra CRYPTO frames is drawn per packet, not fixed at the
    // ceiling; a split that no longer fits the padding budget ends the loop.
    let target = rng.random_range(2..=10);
    for _ in 0..target {
        if padding < threshold {
            break;
        }
        let index = rng.random_range(0..frames.len());
        let frame = &frames[index];
        if frame.data.len() < 2 {
            continue;
        }
        let at = rng.random_range(1..frame.data.len());
        let off = frame.offset as usize;
        let extra = plan::header(off, at) + plan::header(off + at, frame.data.len() - at)
            - plan::header(off, frame.data.len());
        if extra > padding {
            break;
        }
        let old = frames.remove(index);
        frames.push(Crypto {
            offset: old.offset,
            data: old.data.slice(..at),
        });
        frames.push(Crypto {
            offset: old.offset + at as u64,
            data: old.data.slice(at..),
        });
        padding -= extra;
    }
    Ok(padding)
}

/// Cut the padding budget into a random number of positive parts, at most one
/// per gap between the other pieces, so the count is not capped at a constant.
fn spread_padding<R: Rng + CryptoRng>(pieces: &mut Vec<Piece>, left: usize, rng: &mut R) {
    if left == 0 {
        return;
    }
    let parts = rng.random_range(1..=left.min(pieces.len() + 1));
    let mut cuts = rand::seq::index::sample(rng, left - 1, parts - 1).into_vec();
    cuts.iter_mut().for_each(|c| *c += 1);
    cuts.sort_unstable();
    let mut last = 0;
    for cut in cuts.into_iter().chain(std::iter::once(left)) {
        pieces.push(Piece::Padding(cut - last));
        last = cut;
    }
}

pub(super) fn encode<R: Rng + CryptoRng>(
    mut frames: Vec<Crypto>,
    cap: usize,
    rng: &mut R,
) -> Result<Encoded, ()> {
    let original_padding = cap.checked_sub(cost(&frames)).ok_or(())?;
    let padding = split(&mut frames, cap, rng)?;
    let pings = if padding < 2 {
        padding
    } else {
        rng.random_range(2..=10.min(padding))
    };
    let mut pieces = frames.into_iter().map(Piece::Crypto).collect::<Vec<_>>();
    pieces.extend((0..pings).map(|_| Piece::Ping));
    spread_padding(&mut pieces, padding - pings, rng);
    if original_padding > 0 {
        pieces.shuffle(rng);
    }
    let mut out = Encoded {
        bytes: Vec::with_capacity(cap),
        crypto: Vec::new(),
        pings,
    };
    for piece in pieces {
        match piece {
            Piece::Crypto(f) => {
                f.encode(&mut out.bytes);
                out.crypto.push(f);
            }
            Piece::Ping => out.bytes.write(VarInt::from_u32(1)),
            Piece::Padding(n) => out.bytes.resize(out.bytes.len() + n, 0),
        }
    }
    if out.bytes.len() != cap {
        return Err(());
    }
    Ok(out)
}
