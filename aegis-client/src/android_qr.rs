//! QR locator for a camera frame. Versions 1–6, byte and alphanumeric modes.
//! The shell passes luminance; it does not decode.

mod reed_solomon;

use reed_solomon::rs_correct;
#[cfg(test)]
use reed_solomon::rs_encode;

const MAX_SIDE: usize = 512;

struct Blocks {
    ecc: u8,
    data: &'static [u8],
}

// Indexed by version 1–6, then L, M, Q, H.
const TABLES: [[Blocks; 4]; 6] = [
    [
        Blocks {
            ecc: 7,
            data: &[19],
        },
        Blocks {
            ecc: 10,
            data: &[16],
        },
        Blocks {
            ecc: 13,
            data: &[13],
        },
        Blocks {
            ecc: 17,
            data: &[9],
        },
    ],
    [
        Blocks {
            ecc: 10,
            data: &[34],
        },
        Blocks {
            ecc: 16,
            data: &[28],
        },
        Blocks {
            ecc: 22,
            data: &[22],
        },
        Blocks {
            ecc: 28,
            data: &[16],
        },
    ],
    [
        Blocks {
            ecc: 15,
            data: &[55],
        },
        Blocks {
            ecc: 26,
            data: &[44],
        },
        Blocks {
            ecc: 18,
            data: &[17, 17],
        },
        Blocks {
            ecc: 22,
            data: &[13, 13],
        },
    ],
    [
        Blocks {
            ecc: 20,
            data: &[80],
        },
        Blocks {
            ecc: 18,
            data: &[32, 32],
        },
        Blocks {
            ecc: 26,
            data: &[24, 24],
        },
        Blocks {
            ecc: 16,
            data: &[9, 9, 9, 9],
        },
    ],
    [
        Blocks {
            ecc: 26,
            data: &[108],
        },
        Blocks {
            ecc: 24,
            data: &[43, 43],
        },
        Blocks {
            ecc: 18,
            data: &[15, 15, 16, 16],
        },
        Blocks {
            ecc: 22,
            data: &[11, 11, 12, 12],
        },
    ],
    [
        Blocks {
            ecc: 18,
            data: &[68, 68],
        },
        Blocks {
            ecc: 16,
            data: &[27, 27, 27, 27],
        },
        Blocks {
            ecc: 24,
            data: &[19, 19, 19, 19],
        },
        Blocks {
            ecc: 28,
            data: &[15, 15, 15, 15],
        },
    ],
];

fn level_index(ecc: u8) -> usize {
    match ecc {
        0b01 => 0,
        0b00 => 1,
        0b11 => 2,
        _ => 3,
    }
}

fn format_bits(ecc: u8, mask: u8) -> u16 {
    let data = (u16::from(ecc) << 3) | u16::from(mask);
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ if (rem >> 9) & 1 == 1 { 0x537 } else { 0 };
    }
    ((data << 10) | (rem & 0x3ff)) ^ 0x5412
}

fn hamming(left: u16, right: u16) -> u32 {
    (left ^ right).count_ones()
}

/// Luminance, row-major. Black modules are the dark pixels.
pub fn decode_luma(pixels: &[u8], width: usize, height: usize) -> Option<String> {
    if width == 0 || height == 0 || width > MAX_SIDE || height > MAX_SIDE {
        return None;
    }
    if pixels.len() < width.saturating_mul(height) {
        return None;
    }
    let (points, observed) = find_finders(pixels, width, height)?;
    let (module, version) = measure(&points, observed)?;
    let grid = sample(pixels, width, height, &points, module, version)?;
    decode_grid(&grid)
}

fn find_finders(pixels: &[u8], width: usize, height: usize) -> Option<([Point; 3], f32)> {
    let mut hits: Vec<Sight> = Vec::new();
    for y in 0..height {
        let mut runs = Vec::new();
        let mut last = pixel(pixels, width, 0, y) < 128;
        let mut start = 0usize;
        for x in 1..=width {
            let dark = x < width && pixel(pixels, width, x, y) < 128;
            if dark != last {
                runs.push((start, x - start, last));
                start = x;
                last = dark;
            }
        }
        if start < width {
            runs.push((start, width - start, last));
        }
        for index in 2..runs.len().saturating_sub(2) {
            let window = [
                runs[index - 2],
                runs[index - 1],
                runs[index],
                runs[index + 1],
                runs[index + 2],
            ];
            if !window[0].2 || !window[2].2 || !window[4].2 || window[1].2 || window[3].2 {
                continue;
            }
            let counts = [
                window[0].1,
                window[1].1,
                window[2].1,
                window[3].1,
                window[4].1,
            ];
            if !ratio_ok(counts) {
                continue;
            }
            let total: usize = counts.iter().sum();
            let x = window[0].0 + total / 2;
            let module = (counts[0] + counts[1] + counts[3] + counts[4]) as f32 / 4.0;
            if vertical_finder(pixels, width, height, x, y, module) {
                hits.push(Sight {
                    at: Point {
                        x: x as f32,
                        y: y as f32,
                    },
                    module,
                });
            }
        }
    }
    let clusters = cluster_sights(&hits, 8.0);
    if clusters.len() < 3 {
        return None;
    }
    let centers: Vec<Point> = clusters.iter().map(|sight| sight.at).collect();
    let ordered = best_trio(&centers)?;
    let mut sum = 0.0f32;
    for point in ordered {
        let sight = clusters
            .iter()
            .find(|sight| distance(sight.at, point) < 1.0)?;
        sum += sight.module;
    }
    Some((ordered, sum / 3.0))
}

fn vertical_finder(
    pixels: &[u8],
    width: usize,
    height: usize,
    x: usize,
    y: usize,
    module: f32,
) -> bool {
    if x >= width || y >= height {
        return false;
    }
    let mut above = Vec::new();
    let mut cursor = y;
    let mut dark = pixel(pixels, width, x, y) < 128;
    while cursor > 0 {
        let next = pixel(pixels, width, x, cursor - 1) < 128;
        if next != dark {
            break;
        }
        cursor -= 1;
    }
    let mut start = cursor;
    dark = pixel(pixels, width, x, start) < 128;
    let scan_start = start;
    for yy in scan_start..=height {
        let bit = yy < height && pixel(pixels, width, x, yy) < 128;
        if bit != dark {
            above.push((yy - start, dark));
            start = yy;
            dark = bit;
        }
        if above.len() == 5 {
            break;
        }
    }
    if start < height && above.len() < 5 {
        above.push((height - start, dark));
    }
    // Rebuild a 5-run window centered on the run that contains y.
    let mut runs = Vec::new();
    let mut color = pixel(pixels, width, x, 0) < 128;
    let mut began = 0usize;
    for yy in 1..=height {
        let bit = yy < height && pixel(pixels, width, x, yy) < 128;
        if bit != color {
            runs.push((began, yy - began, color));
            began = yy;
            color = bit;
        }
    }
    if began < height {
        runs.push((began, height - began, color));
    }
    for i in 2..runs.len().saturating_sub(2) {
        let window = [runs[i - 2], runs[i - 1], runs[i], runs[i + 1], runs[i + 2]];
        if !window[0].2 || !window[2].2 || !window[4].2 || window[1].2 || window[3].2 {
            continue;
        }
        let counts = [
            window[0].1,
            window[1].1,
            window[2].1,
            window[3].1,
            window[4].1,
        ];
        if !ratio_ok(counts) {
            continue;
        }
        let top = window[0].0;
        let bottom = window[4].0 + window[4].1;
        if y >= top && y < bottom {
            let size = (counts[0] + counts[1] + counts[3] + counts[4]) as f32 / 4.0;
            return (size - module).abs() <= module.max(1.0);
        }
    }
    false
}

fn ratio_ok(counts: [usize; 5]) -> bool {
    let module = (counts[0] + counts[1] + counts[3] + counts[4]) as f32 / 4.0;
    if module < 1.0 {
        return false;
    }
    let expected = [1.0, 1.0, 3.0, 1.0, 1.0];
    counts.iter().zip(expected).all(|(count, expect)| {
        let got = *count as f32 / module;
        (got - expect).abs() <= 0.75
    })
}

#[derive(Clone, Copy)]
struct Sight {
    at: Point,
    module: f32,
}

fn cluster_sights(hits: &[Sight], radius: f32) -> Vec<Sight> {
    let mut groups: Vec<Vec<Sight>> = Vec::new();
    for hit in hits {
        if let Some(group) = groups.iter_mut().find(|group| {
            let center = average(&group.iter().map(|sight| sight.at).collect::<Vec<_>>());
            distance(center, hit.at) <= radius
        }) {
            group.push(*hit);
        } else {
            groups.push(vec![*hit]);
        }
    }
    groups
        .into_iter()
        .map(|group| {
            let points: Vec<Point> = group.iter().map(|sight| sight.at).collect();
            let module = group.iter().map(|sight| sight.module).sum::<f32>() / group.len() as f32;
            Sight {
                at: average(&points),
                module,
            }
        })
        .collect()
}

fn best_trio(points: &[Point]) -> Option<[Point; 3]> {
    let mut best: Option<(f32, [Point; 3])> = None;
    for i in 0..points.len() {
        for j in i + 1..points.len() {
            for k in j + 1..points.len() {
                let trio = [points[i], points[j], points[k]];
                let Some(ordered) = order_finders(trio) else {
                    continue;
                };
                let leg_a = distance(ordered[0], ordered[1]);
                let leg_b = distance(ordered[0], ordered[2]);
                if leg_a < 8.0 || leg_b < 8.0 {
                    continue;
                }
                let ratio = leg_a.max(leg_b) / leg_a.min(leg_b);
                if ratio > 1.4 {
                    continue;
                }
                let score = (ratio - 1.0).abs();
                if best.as_ref().is_none_or(|pair| score < pair.0) {
                    best = Some((score, ordered));
                }
            }
        }
    }
    best.map(|(_, ordered)| ordered)
}

fn order_finders(points: [Point; 3]) -> Option<[Point; 3]> {
    for index in 0..3 {
        let origin = points[index];
        let a = points[(index + 1) % 3];
        let b = points[(index + 2) % 3];
        let va = (a.x - origin.x, a.y - origin.y);
        let vb = (b.x - origin.x, b.y - origin.y);
        let cross = va.0 * vb.1 - va.1 * vb.0;
        let dot = va.0 * vb.0 + va.1 * vb.1;
        if cross > 0.0 && dot.abs() < (distance(origin, a) * distance(origin, b)) * 0.5 {
            let (right, bottom) = if a.x + a.y > b.x + b.y {
                // farther along x is the top-right when the image is upright,
                // but rotation swaps them. The vector with the larger x in the
                // origin frame is the top-right only after we compare axes.
                if va.0.abs() > va.1.abs() {
                    (a, b)
                } else {
                    (b, a)
                }
            } else if vb.0.abs() > vb.1.abs() {
                (b, a)
            } else {
                (a, b)
            };
            let _ = (right, bottom, dot);
            // Top-right is the neighbor whose offset is more horizontal.
            let (tr, bl) = if va.0.abs() >= vb.0.abs() {
                (a, b)
            } else {
                (b, a)
            };
            return Some([origin, tr, bl]);
        }
    }
    None
}

fn measure(points: &[Point; 3], observed: f32) -> Option<(f32, usize)> {
    if observed < 1.0 {
        return None;
    }
    // A square of finders fits every version. The run width picks one:
    // finder centers are (size - 7) modules apart.
    let span = distance(points[0], points[1]);
    let other = distance(points[0], points[2]);
    let mut best: Option<(usize, f32)> = None;
    for version in 1..=6 {
        let size = 21 + 4 * (version - 1);
        let expected = (size - 7) as f32 * observed;
        let error = (span - expected).abs() + (other - expected).abs();
        if best.as_ref().is_none_or(|pair| error < pair.1) {
            best = Some((version, error));
        }
    }
    let (version, error) = best?;
    if error > observed * 6.0 {
        return None;
    }
    Some((observed, version))
}

fn sample(
    pixels: &[u8],
    width: usize,
    height: usize,
    points: &[Point; 3],
    _module: f32,
    version: usize,
) -> Option<Vec<Vec<bool>>> {
    let size = 21 + 4 * (version - 1);
    let tl = (3.5, 3.5);
    let tr = (size as f32 - 3.5, 3.5);
    let bl = (3.5, size as f32 - 3.5);
    let affine = affine_from([tl, tr, bl], [points[0], points[1], points[2]])?;
    let mut grid = vec![vec![false; size]; size];
    for (row, line) in grid.iter_mut().enumerate() {
        for (col, cell) in line.iter_mut().enumerate() {
            let (x, y) = apply(&affine, col as f32 + 0.5, row as f32 + 0.5);
            let ix = x.round() as isize;
            let iy = y.round() as isize;
            if ix < 0 || iy < 0 || ix as usize >= width || iy as usize >= height {
                return None;
            }
            *cell = pixel(pixels, width, ix as usize, iy as usize) < 128;
        }
    }
    Some(grid)
}

fn decode_grid(grid: &[Vec<bool>]) -> Option<String> {
    let size = grid.len();
    if size < 21 || !(size - 17).is_multiple_of(4) {
        return None;
    }
    let version = (size - 17) / 4;
    if !(1..=6).contains(&version) {
        return None;
    }
    let (ecc, mask) = read_format(grid)?;
    let table = &TABLES[version - 1][level_index(ecc)];
    let reserved = reserved_map(size, version);
    let mut bits = Vec::new();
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
                let mut dark = grid[y][x];
                if mask_flips(mask, x, y) {
                    dark = !dark;
                }
                bits.push(dark);
            }
        }
        right -= 2;
    }
    let codewords = bits_to_bytes(&bits);
    let data = correct(&codewords, table)?;
    read_payload(&data, version)
}

fn read_format(grid: &[Vec<bool>]) -> Option<(u8, u8)> {
    let size = grid.len();
    let mut bits = 0u16;
    for (i, row) in grid.iter().enumerate().take(6) {
        if row[8] {
            bits |= 1 << i;
        }
    }
    if grid[7][8] {
        bits |= 1 << 6;
    }
    if grid[8][8] {
        bits |= 1 << 7;
    }
    if grid[8][7] {
        bits |= 1 << 8;
    }
    for i in 9..15 {
        if grid[8][14 - i] {
            bits |= 1 << i;
        }
    }
    let mut alt = 0u16;
    for i in 0..8 {
        if grid[8][size - 1 - i] {
            alt |= 1 << i;
        }
    }
    for i in 8..15 {
        if grid[size - 15 + i][8] {
            alt |= 1 << i;
        }
    }
    closest_format(bits).or_else(|| closest_format(alt))
}

fn closest_format(bits: u16) -> Option<(u8, u8)> {
    let mut best: Option<(u32, u8, u8)> = None;
    for ecc in [0b01u8, 0b00, 0b11, 0b10] {
        for mask in 0..8u8 {
            let distance = hamming(bits, format_bits(ecc, mask));
            if best.as_ref().is_none_or(|pair| distance < pair.0) {
                best = Some((distance, ecc, mask));
            }
        }
    }
    let (distance, ecc, mask) = best?;
    if distance <= 3 {
        Some((ecc, mask))
    } else {
        None
    }
}

fn reserved_map(size: usize, version: usize) -> Vec<Vec<bool>> {
    let mut reserved = vec![vec![false; size]; size];
    let mark = |reserved: &mut [Vec<bool>], row: usize, col: usize| {
        if row < size && col < size {
            reserved[row][col] = true;
        }
    };
    for row in 0..9 {
        for col in 0..9 {
            mark(&mut reserved, row, col);
        }
    }
    for row in 0..9 {
        for col in (size - 8)..size {
            mark(&mut reserved, row, col);
        }
    }
    for row in (size - 8)..size {
        for col in 0..9 {
            mark(&mut reserved, row, col);
        }
    }
    // The 9x9 corner includes the separator. Timing sits on row/col 6.
    for index in 0..size {
        mark(&mut reserved, 6, index);
        mark(&mut reserved, index, 6);
    }
    mark(&mut reserved, size - 8, 8);
    for i in 0..6 {
        mark(&mut reserved, i, 8);
    }
    mark(&mut reserved, 7, 8);
    mark(&mut reserved, 8, 8);
    mark(&mut reserved, 8, 7);
    for i in 9..15 {
        mark(&mut reserved, 8, 14 - i);
    }
    for i in 0..8 {
        mark(&mut reserved, 8, size - 1 - i);
    }
    for i in 8..15 {
        mark(&mut reserved, size - 15 + i, 8);
    }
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
            if (row < 9 && col < 9) || (row < 9 && col > size - 10) || (row > size - 10 && col < 9)
            {
                continue;
            }
            for dr in -2..=2 {
                for dc in -2..=2 {
                    mark(
                        &mut reserved,
                        (row as isize + dr) as usize,
                        (col as isize + dc) as usize,
                    );
                }
            }
        }
    }
    reserved
}

fn mask_flips(mask: u8, x: usize, y: usize) -> bool {
    match mask {
        0 => (x + y).is_multiple_of(2),
        1 => y.is_multiple_of(2),
        2 => x.is_multiple_of(3),
        3 => (x + y).is_multiple_of(3),
        4 => (x / 3 + y / 2).is_multiple_of(2),
        5 => (x * y) % 2 + (x * y) % 3 == 0,
        6 => ((x * y) % 2 + (x * y) % 3).is_multiple_of(2),
        _ => ((x + y) % 2 + (x * y) % 3).is_multiple_of(2),
    }
}

fn bits_to_bytes(bits: &[bool]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut index = 0;
    while index + 8 <= bits.len() {
        let mut byte = 0u8;
        for shift in 0..8 {
            if bits[index + shift] {
                byte |= 1 << (7 - shift);
            }
        }
        out.push(byte);
        index += 8;
    }
    out
}

fn correct(codewords: &[u8], table: &Blocks) -> Option<Vec<u8>> {
    let ecc = table.ecc as usize;
    let blocks = table.data.len();
    let max_data = table.data.iter().copied().max().unwrap_or(0) as usize;
    let data_total: usize = table.data.iter().map(|len| *len as usize).sum();
    let needed = data_total + ecc * blocks;
    if codewords.len() < needed {
        return None;
    }
    let mut data_blocks = vec![Vec::new(); blocks];
    let mut offset = 0;
    for i in 0..max_data {
        for (block, len) in data_blocks.iter_mut().zip(table.data) {
            if i < *len as usize {
                block.push(codewords[offset]);
                offset += 1;
            }
        }
    }
    let mut ecc_blocks = vec![vec![0u8; ecc]; blocks];
    for i in 0..ecc {
        for block in &mut ecc_blocks {
            block[i] = codewords[offset];
            offset += 1;
        }
    }
    let mut plain = Vec::new();
    for (data, parity) in data_blocks.iter_mut().zip(ecc_blocks.iter()) {
        let mut msg = data.clone();
        msg.extend_from_slice(parity);
        if !rs_correct(&mut msg, ecc) {
            return None;
        }
        plain.extend_from_slice(&msg[..data.len()]);
    }
    Some(plain)
}

fn read_payload(data: &[u8], version: usize) -> Option<String> {
    let mut bits = Vec::new();
    for byte in data {
        for shift in (0..8).rev() {
            bits.push((byte >> shift) & 1 == 1);
        }
    }
    let mut cursor = 0usize;
    let mut text = String::new();
    let count_bits = if version < 10 { 8 } else { 16 };
    while cursor + 4 <= bits.len() {
        let mode = take_bits(&bits, &mut cursor, 4)?;
        if mode == 0 {
            break;
        }
        match mode {
            0b0100 => {
                let count = take_bits(&bits, &mut cursor, count_bits)? as usize;
                if cursor + count * 8 > bits.len() {
                    return None;
                }
                for _ in 0..count {
                    let byte = take_bits(&bits, &mut cursor, 8)? as u8;
                    text.push(char::from(byte));
                }
            }
            0b0010 => {
                let width = if version < 10 { 9 } else { 11 };
                let count = take_bits(&bits, &mut cursor, width)? as usize;
                let alphabet = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
                let mut left = count;
                while left >= 2 {
                    let value = take_bits(&bits, &mut cursor, 11)? as usize;
                    text.push(char::from(alphabet[value / 45]));
                    text.push(char::from(alphabet[value % 45]));
                    left -= 2;
                }
                if left == 1 {
                    let value = take_bits(&bits, &mut cursor, 6)? as usize;
                    text.push(char::from(alphabet[value]));
                }
            }
            0b0001 => {
                let width = if version < 10 { 10 } else { 12 };
                let count = take_bits(&bits, &mut cursor, width)? as usize;
                let mut left = count;
                while left >= 3 {
                    let value = take_bits(&bits, &mut cursor, 10)?;
                    text.push_str(&format!("{value:03}"));
                    left -= 3;
                }
                if left == 2 {
                    let value = take_bits(&bits, &mut cursor, 7)?;
                    text.push_str(&format!("{value:02}"));
                } else if left == 1 {
                    let value = take_bits(&bits, &mut cursor, 4)?;
                    text.push_str(&format!("{value}"));
                }
            }
            _ => return None,
        }
    }
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn take_bits(bits: &[bool], cursor: &mut usize, width: usize) -> Option<u16> {
    if *cursor + width > bits.len() || width > 16 {
        return None;
    }
    let mut value = 0u16;
    for _ in 0..width {
        value <<= 1;
        if bits[*cursor] {
            value |= 1;
        }
        *cursor += 1;
    }
    Some(value)
}

mod geometry;
use geometry::*;

include!("android_qr_tests.rs");
