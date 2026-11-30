//! Construct base CRYPTO coverage from the observed family, not one packet.
use crate::frame::Crypto;
use bytes::Bytes;
use rand::{CryptoRng, Rng, RngExt};

fn width(n: usize) -> usize {
    if n < 64 {
        1
    } else if n < 16384 {
        2
    } else if n < (1 << 30) {
        4
    } else {
        8
    }
}
pub(super) fn header(offset: usize, len: usize) -> usize {
    1 + width(offset) + width(len)
}

pub(super) fn partition<R: Rng + CryptoRng>(
    hello: &Bytes,
    rng: &mut R,
) -> Result<Vec<Vec<Crypto>>, ()> {
    let size = hello.len();
    if !(5..=65536).contains(&size)
        || hello[0] != 1
        || 4 + usize::from(hello[1]) * 65536 + usize::from(hello[2]) * 256 + usize::from(hello[3])
            != size
    {
        return Err(());
    }
    let m = header(size - 1, size);
    let first_capacity = 1215 - 2 * m;
    if size <= first_capacity {
        return Ok(vec![vec![Crypto {
            offset: 0,
            data: hello.clone(),
        }]]);
    }
    let other = 1215 - m;
    let count = (size + m).div_ceil(other);
    if count > 32 {
        return Err(());
    }
    let first_data = (size + m).div_ceil(count) - m;
    let head = rng.random_range(55..=86);
    if first_data <= head {
        return Err(());
    }
    let tail = size - (first_data - head);
    let mut packets = vec![vec![
        Crypto {
            offset: 0,
            data: hello.slice(..head),
        },
        Crypto {
            offset: tail as u64,
            data: hello.slice(tail..),
        },
    ]];
    let mut cursor = head;
    while cursor < tail {
        let n = (tail - cursor).min(1214 - header(cursor, tail - cursor));
        if n == 0 {
            return Err(());
        }
        packets.push(vec![Crypto {
            offset: cursor as u64,
            data: hello.slice(cursor..cursor + n),
        }]);
        cursor += n;
    }
    if packets.len() > 32 {
        return Err(());
    }
    Ok(packets)
}
