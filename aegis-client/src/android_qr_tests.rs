#[cfg(test)]
fn paint(version: usize, text: &str) -> Option<(Vec<u8>, usize)> {
    let grid = encode_grid(version, text)?;
    let size = grid.len();
    let quiet = 4usize;
    let scale = 6usize;
    let side = (size + quiet * 2) * scale;
    let mut pixels = vec![255u8; side * side];
    for (row, modules) in grid.iter().enumerate() {
        for (col, dark) in modules.iter().enumerate() {
            if !*dark {
                continue;
            }
            for dy in 0..scale {
                for dx in 0..scale {
                    let y = (row + quiet) * scale + dy;
                    let x = (col + quiet) * scale + dx;
                    pixels[y * side + x] = 0;
                }
            }
        }
    }
    Some((pixels, side))
}

#[cfg(test)]
fn encode_grid(version: usize, text: &str) -> Option<Vec<Vec<bool>>> {
    let table = &TABLES[version - 1][1];
    let data_len: usize = table.data.iter().map(|len| *len as usize).sum();
    let mut bits = Vec::new();
    push_bits(&mut bits, 0b0100, 4);
    push_bits(&mut bits, text.len() as u16, 8);
    for byte in text.bytes() {
        push_bits(&mut bits, u16::from(byte), 8);
    }
    let capacity = data_len * 8;
    for _ in 0..4 {
        if bits.len() >= capacity {
            break;
        }
        bits.push(false);
    }
    while bits.len() % 8 != 0 {
        bits.push(false);
    }
    let mut bytes = bits_to_bytes(&bits);
    let mut pad = 0xec_u8;
    while bytes.len() < data_len {
        bytes.push(pad);
        pad ^= 0xec ^ 0x11;
    }
    bytes.truncate(data_len);
    let codewords = encode_blocks(&bytes, table);
    let size = 21 + 4 * (version - 1);
    let mut dark = vec![vec![false; size]; size];
    draw_function(&mut dark, version);
    let reserved = reserved_map(size, version);
    let mut stream = Vec::new();
    for byte in &codewords {
        for shift in (0..8).rev() {
            stream.push((byte >> shift) & 1 == 1);
        }
    }
    let mut index = 0usize;
    let mut right = size as isize - 1;
    while right >= 1 {
        if right == 6 {
            right = 5;
        }
        for vert in 0..size {
            for delta in 0..2 {
                let x = (right - delta) as usize;
                let upward = ((right + 1) & 2) == 0;
                let y = if upward { size - 1 - vert } else { vert };
                if reserved[y][x] {
                    continue;
                }
                let mut bit = stream.get(index).copied().unwrap_or(false);
                index += 1;
                if mask_flips(0, x, y) {
                    bit = !bit;
                }
                dark[y][x] = bit;
            }
        }
        right -= 2;
    }
    let format = format_bits(0b00, 0);
    draw_format(&mut dark, format);
    Some(dark)
}

#[cfg(test)]
fn push_bits(bits: &mut Vec<bool>, value: u16, width: usize) {
    for shift in (0..width).rev() {
        bits.push((value >> shift) & 1 == 1);
    }
}

#[cfg(test)]
fn encode_blocks(data: &[u8], table: &Blocks) -> Vec<u8> {
    let mut offset = 0;
    let mut blocks = Vec::new();
    let mut eccs = Vec::new();
    for len in table.data {
        let len = *len as usize;
        let part = data[offset..offset + len].to_vec();
        offset += len;
        eccs.push(rs_encode(&part, table.ecc as usize));
        blocks.push(part);
    }
    let max_data = blocks.iter().map(Vec::len).max().unwrap_or(0);
    let mut out = Vec::new();
    for i in 0..max_data {
        for block in &blocks {
            if i < block.len() {
                out.push(block[i]);
            }
        }
    }
    let ecc_len = eccs.first().map(Vec::len).unwrap_or(0);
    for i in 0..ecc_len {
        for ecc in &eccs {
            out.push(ecc[i]);
        }
    }
    out
}

#[cfg(test)]
fn draw_function(dark: &mut [Vec<bool>], version: usize) {
    let size = dark.len();
    let finder = |dark: &mut [Vec<bool>], row: usize, col: usize| {
        for r in 0..7 {
            for c in 0..7 {
                let edge = r == 0 || r == 6 || c == 0 || c == 6;
                let core = (2..5).contains(&r) && (2..5).contains(&c);
                dark[row + r][col + c] = edge || core;
            }
        }
    };
    finder(dark, 0, 0);
    finder(dark, 0, size - 7);
    finder(dark, size - 7, 0);
    for (i, module) in dark[6].iter_mut().enumerate().take(size - 8).skip(8) {
        *module = i % 2 == 0;
    }
    for (i, row) in dark.iter_mut().enumerate().take(size - 8).skip(8) {
        row[6] = i % 2 == 0;
    }
    dark[size - 8][8] = true;
    let centers: &[usize] = match version {
        2 => &[6, 18],
        3 => &[6, 22],
        4 => &[6, 26],
        5 => &[6, 30],
        6 => &[6, 34],
        _ => &[],
    };
    for &row in centers {
        for &col in centers {
            if (row < 9 && col < 9) || (row < 9 && col + 9 > size) || (col < 9 && row + 9 > size) {
                continue;
            }
            for dr in -2i32..=2 {
                for dc in -2i32..=2 {
                    let edge = dr.abs() == 2 || dc.abs() == 2;
                    dark[(row as i32 + dr) as usize][(col as i32 + dc) as usize] =
                        edge || (dr == 0 && dc == 0);
                }
            }
        }
    }
}

#[cfg(test)]
fn draw_format(dark: &mut [Vec<bool>], bits: u16) {
    let size = dark.len();
    let bit = |index: usize| (bits >> index) & 1 == 1;
    for (i, row) in dark.iter_mut().enumerate().take(6) {
        row[8] = bit(i);
    }
    dark[7][8] = bit(6);
    dark[8][8] = bit(7);
    dark[8][7] = bit(8);
    for i in 9..15 {
        dark[8][14 - i] = bit(i);
    }
    for i in 0..8 {
        dark[8][size - 1 - i] = bit(i);
    }
    for i in 8..15 {
        dark[size - 15 + i][8] = bit(i);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn medium_mask_zero_format_is_the_known_word() {
        assert_eq!(format_bits(0b00, 0), 0x5412);
    }

    #[test]
    fn rs_accepts_its_own_codeword() {
        let data = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let parity = rs_encode(&data, 10);
        let mut msg = data.to_vec();
        msg.extend_from_slice(&parity);
        assert!(rs_correct(&mut msg, 10), "syndrome of a fresh codeword");
        msg[0] ^= 0x01;
        assert!(rs_correct(&mut msg, 10), "one byte corrected");
        assert_eq!(&msg[..16], &data);
    }

    #[test]
    fn a_byte_code_round_trips_through_a_bitmap() {
        let text = "aegis-invite:Ab1";
        let (pixels, side) = paint(2, text).expect("encode");
        let decoded = decode_luma(&pixels, side, side).expect("decode");
        assert_eq!(decoded, text);
    }

    #[test]
    fn one_flipped_codeword_is_corrected() {
        let text = "Hi";
        let mut grid = encode_grid(1, text).expect("grid");
        assert_eq!(decode_grid(&grid).as_deref(), Some(text));
        // Flip a data module that is not a function module. Column 20, row 20
        // is inside the bottom-right data area of version 1.
        grid[20][20] = !grid[20][20];
        let decoded = decode_grid(&grid).expect("correct");
        assert_eq!(decoded, text);
    }
}
