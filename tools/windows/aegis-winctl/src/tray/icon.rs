//! A neutral solid-color icon generated from integers, without owner artwork.
//! Five BMP entries preserve the existing size selection and state tinting.

const ICON_BYTES: usize = 19_278;
const fn put_u32(out: &mut [u8; ICON_BYTES], at: usize, value: u32) {
    let bytes = value.to_le_bytes();
    let mut i = 0;
    while i < 4 {
        out[at + i] = bytes[i];
        i += 1;
    }
}

const fn neutral_icon() -> [u8; ICON_BYTES] {
    let mut out = [0; ICON_BYTES];
    out[2] = 1;
    out[4] = 5;
    let sizes = [16usize, 20, 24, 32, 48];
    let mut offset = 86;
    let mut i = 0;
    while i < sizes.len() {
        let size = sizes[i];
        let length = 40 + size * size * 4 + ((size + 31) / 32) * 4 * size;
        let at = 6 + 16 * i;
        out[at] = size as u8;
        out[at + 1] = size as u8;
        out[at + 4] = 1;
        out[at + 6] = 32;
        put_u32(&mut out, at + 8, length as u32);
        put_u32(&mut out, at + 12, offset as u32);
        put_u32(&mut out, offset, 40);
        put_u32(&mut out, offset + 4, size as u32);
        put_u32(&mut out, offset + 8, (size * 2) as u32);
        out[offset + 12] = 1;
        out[offset + 14] = 32;
        let mut pixel = offset + 40;
        while pixel < offset + 40 + size * size * 4 {
            out[pixel] = 190;
            out[pixel + 1] = 110;
            out[pixel + 2] = 50;
            out[pixel + 3] = 255;
            pixel += 4;
        }
        offset += length;
        i += 1;
    }
    out
}

pub(crate) const TRAY_ICO: &[u8] = &neutral_icon();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tint {
    Normal,
    Grey,
    Busy,
    Alert,
}

/// One image of an `.ico`: its square size and its bytes (a
/// BITMAPINFOHEADER image or a PNG).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Entry<'a> {
    pub(crate) size: u32,
    pub(crate) bytes: &'a [u8],
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The entries of an `.ico`, every offset and length checked.
pub(crate) fn parse(ico: &[u8]) -> Result<Vec<Entry<'_>>, &'static str> {
    if u16_at(ico, 0) != Some(0) || u16_at(ico, 2) != Some(1) {
        return Err("ico_header");
    }
    let count = usize::from(u16_at(ico, 4).ok_or("ico_header")?);
    if count == 0 || count > 32 {
        return Err("ico_count");
    }
    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        let at = 6 + 16 * index;
        let width = *ico.get(at).ok_or("ico_entry")?;
        let height = *ico.get(at + 1).ok_or("ico_entry")?;
        let length = u32_at(ico, at + 8).ok_or("ico_entry")? as usize;
        let offset = u32_at(ico, at + 12).ok_or("ico_entry")? as usize;
        let end = offset.checked_add(length).ok_or("ico_entry")?;
        let bytes = ico.get(offset..end).ok_or("ico_entry")?;
        let size = if width == 0 { 256 } else { u32::from(width) };
        if width != height || bytes.len() < 8 {
            return Err("ico_entry");
        }
        entries.push(Entry { size, bytes });
    }
    Ok(entries)
}

/// The entry for `size` pixels: exact, else the next larger, else the
/// largest.
pub(crate) fn pick<'a>(entries: &[Entry<'a>], size: u32) -> Option<Entry<'a>> {
    let exact_or_larger = entries
        .iter()
        .filter(|entry| entry.size >= size)
        .min_by_key(|entry| entry.size);
    exact_or_larger
        .or_else(|| entries.iter().max_by_key(|entry| entry.size))
        .copied()
}

/// The pixel area of a 32-bit BMP entry: width, height and the BGRA range.
fn bgra_range(image: &[u8]) -> Option<(usize, usize, std::ops::Range<usize>)> {
    if u32_at(image, 0)? != 40 || u16_at(image, 14)? != 32 || u32_at(image, 16)? != 0 {
        return None;
    }
    let width = usize::try_from(i32::from_le_bytes(image.get(4..8)?.try_into().ok()?)).ok()?;
    let doubled = usize::try_from(i32::from_le_bytes(image.get(8..12)?.try_into().ok()?)).ok()?;
    let height = doubled / 2;
    let end = 40usize.checked_add(width.checked_mul(height)?.checked_mul(4)?)?;
    (end <= image.len()).then_some((width, height, 40..end))
}

/// A copy of one entry in `tint`. PNG entries and anything that is not a
/// plain 32-bit BMP are returned unchanged.
pub(crate) fn tinted(image: &[u8], tint: Tint) -> Vec<u8> {
    let mut out = image.to_vec();
    let Some((_, _, range)) = bgra_range(image) else {
        return out;
    };
    let target: Option<(u8, u8, u8)> = match tint {
        Tint::Normal => return out,
        Tint::Grey => None,
        Tint::Busy => Some((255, 176, 0)),
        Tint::Alert => Some((232, 48, 48)),
    };
    for pixel in out[range].chunks_exact_mut(4) {
        let (b, g, r) = (pixel[0] as u32, pixel[1] as u32, pixel[2] as u32);
        match target {
            None => {
                let luma = ((r * 30 + g * 59 + b * 11) / 100) as u8;
                pixel[0] = luma;
                pixel[1] = luma;
                pixel[2] = luma;
            }
            Some((tr, tg, tb)) => {
                // Half the pixel, half the colour, scaled by the pixel's own
                // brightness so the dark background stays dark.
                let light = r.max(g).max(b);
                let mix = |own: u32, colour: u8| ((own + colour as u32 * light / 255) / 2) as u8;
                pixel[0] = mix(b, tb);
                pixel[1] = mix(g, tg);
                pixel[2] = mix(r, tr);
            }
        }
    }
    out
}
