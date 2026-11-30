//! Reviewed-place accounting. No address or word parser of its own.
//!
//! A text member is identified by SHA-256. A program member is identified by
//! exact phrase bytes and the recorded count. Those byte ranges, and only
//! those ranges, are replaced with 0x00. The same scanner then reads the copy.
//! A class is cleared only when that copy has no hit of the class and every
//! range the scanner reported on the original bytes sits inside a masked
//! range. 0x00 splits tokens, so a hit glued to the outside of a phrase remains
//! visible. Metadata and symbol hits are never masked here.

use std::collections::BTreeSet;

use super::disclosure::DisclosurePolicy;

pub(super) const SCAN_CHUNK: usize = 64 * 1024;

pub(super) struct Exact {
    pub ranges: Vec<(usize, usize)>,
    pub overlapped: bool,
}

pub(super) fn read_chunk(
    reader: &mut impl std::io::Read,
    buffer: &mut [u8],
) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        let size = reader.read(&mut buffer[filled..])?;
        if size == 0 {
            break;
        }
        filled += size;
    }
    Ok(filled)
}

pub(super) fn scan_overlap(patterns: &[String]) -> usize {
    let longest = patterns.iter().map(String::len).max().unwrap_or(1);
    longest.saturating_sub(1).max(2048)
}

pub(super) fn exact_find(hay: &[u8], needle: &[u8]) -> Exact {
    let mut ranges = Vec::new();
    let mut overlapped = false;
    if needle.is_empty() || hay.len() < needle.len() {
        return Exact { ranges, overlapped };
    }
    let mut from = 0;
    while let Some(start) = find_from(hay, needle, from) {
        let end = start + needle.len();
        if !overlapped && overlaps_inside(hay, needle, start) {
            overlapped = true;
        }
        ranges.push((start, end));
        from = end;
    }
    Exact { ranges, overlapped }
}

pub(super) fn text_ranges(
    bytes: &[u8],
    class: &str,
    patterns: &[String],
    policy: &DisclosurePolicy,
) -> (Vec<(usize, usize)>, bool) {
    let low = lowered(bytes);
    let mut ranges = Vec::new();
    let mut overlapped = false;
    for pattern in patterns {
        if pattern != class {
            continue;
        }
        let found = exact_find(&low, pattern.to_ascii_lowercase().as_bytes());
        overlapped |= found.overlapped;
        ranges.extend(found.ranges);
    }
    for (name, start, end) in policy.ranges_in(&low) {
        if name == class {
            ranges.push((start, end));
        }
    }
    if class == "unexpected_public_ipv4_literal" {
        ranges.extend(super::disclosure::public_ipv4_ranges(&low));
    }
    overlapped |= literal_overlap(&low, class, policy);
    (ranges, overlapped)
}

/// `None` clears the class. `Some` is the refusal reason.
pub(super) fn judge_text(
    bytes: &[u8],
    class: &str,
    sha_matches: bool,
    count: u64,
    patterns: &[String],
    policy: &DisclosurePolicy,
    seen: &[(String, usize, usize)],
) -> Option<&'static str> {
    if !sha_matches {
        return Some("sha256");
    }
    let (ranges, overlapped) = text_ranges(bytes, class, patterns, policy);
    if ranges.len() != count as usize {
        return Some(count_reason(ranges.len()));
    }
    if overlapped {
        return Some("overlap");
    }
    judge_masked(bytes, class, &ranges, patterns, policy, seen)
}

pub(super) fn judge_program(
    bytes: &[u8],
    class: &str,
    needles: &[(&[u8], u64)],
    patterns: &[String],
    policy: &DisclosurePolicy,
    seen: &[(String, usize, usize)],
) -> Option<&'static str> {
    let mut ranges = Vec::new();
    let mut overlapped = false;
    for &(needle, count) in needles {
        let found = exact_find(bytes, needle);
        if found.ranges.len() != count as usize {
            return Some(count_reason(found.ranges.len()));
        }
        overlapped |= found.overlapped;
        ranges.extend(found.ranges);
    }
    let low = lowered(bytes);
    overlapped |= literal_overlap(&low, class, policy);
    for pattern in patterns {
        if pattern == class {
            overlapped |= exact_find(&low, pattern.to_ascii_lowercase().as_bytes()).overlapped;
        }
    }
    if overlapped {
        return Some("overlap");
    }
    judge_masked(bytes, class, &ranges, patterns, policy, seen)
}

pub(super) fn window_hits(
    bytes: &[u8],
    patterns: &[String],
    policy: &DisclosurePolicy,
) -> Vec<(String, usize, usize)> {
    let overlap = scan_overlap(patterns);
    let mut carry = Vec::new();
    let mut base = 0usize;
    let mut offset = 0usize;
    let mut seen = BTreeSet::new();
    while offset < bytes.len() {
        let end = (offset + SCAN_CHUNK).min(bytes.len());
        carry.extend_from_slice(&bytes[offset..end]);
        offset = end;
        carry.make_ascii_lowercase();
        record_window(&mut seen, &carry, base, patterns, policy);
        if carry.len() > overlap {
            let drop_n = carry.len() - overlap;
            carry.drain(..drop_n);
            base += drop_n;
        }
    }
    seen.into_iter().collect()
}

fn judge_masked(
    bytes: &[u8],
    class: &str,
    ranges: &[(usize, usize)],
    patterns: &[String],
    policy: &DisclosurePolicy,
    seen: &[(String, usize, usize)],
) -> Option<&'static str> {
    // 0x00 splits a token. A hit that only borrows bytes from a phrase would
    // disappear, so a range that overlaps a phrase and also sticks out is not
    // covered. A hit that merely sits beside the phrase is left for the rescan:
    // widening the mask is what would hide that neighbor.
    if seen
        .iter()
        .filter(|(name, _, _)| name == class)
        .any(|(_, start, end)| crosses(*start, *end, ranges))
    {
        return Some("uncovered");
    }
    let masked = mask_zero(bytes, ranges);
    if class_remains(&masked, class, patterns, policy) {
        Some("uncovered")
    } else {
        None
    }
}

fn record_window(
    seen: &mut BTreeSet<(String, usize, usize)>,
    window: &[u8],
    base: usize,
    patterns: &[String],
    policy: &DisclosurePolicy,
) {
    // Every range this window's scanner predicates report. The same range in
    // the overlap tail is inserted once. Nothing is dropped because an earlier
    // window saw a longer token: that is how a suffix becomes a hit.
    for (class, start, end) in policy.ranges_in(window) {
        seen.insert((class, base + start, base + end));
    }
    for (start, end) in super::disclosure::public_ipv4_ranges(window) {
        seen.insert((
            "unexpected_public_ipv4_literal".to_owned(),
            base + start,
            base + end,
        ));
    }
    for pattern in patterns {
        let needle = pattern.to_ascii_lowercase().into_bytes();
        for (start, end) in exact_find(window, &needle).ranges {
            seen.insert((pattern.clone(), base + start, base + end));
        }
    }
}

fn class_remains(
    bytes: &[u8],
    class: &str,
    patterns: &[String],
    policy: &DisclosurePolicy,
) -> bool {
    let mut budget = (bytes.len() as u64).saturating_add(1);
    match super::scan_reader(
        std::io::Cursor::new(bytes),
        "masked",
        "archive_bytes",
        patterns,
        policy,
        &mut budget,
    ) {
        Ok(hits) => hits.iter().any(|hit| hit.pattern == class),
        Err(_) => true,
    }
}

fn mask_zero(bytes: &[u8], ranges: &[(usize, usize)]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    for &(start, end) in ranges {
        if start < end && end <= out.len() {
            out[start..end].fill(0);
        }
    }
    out
}

fn inside(start: usize, end: usize, ranges: &[(usize, usize)]) -> bool {
    ranges.iter().any(|&(lo, hi)| lo <= start && end <= hi)
}

fn crosses(start: usize, end: usize, ranges: &[(usize, usize)]) -> bool {
    let overlaps = ranges.iter().any(|&(lo, hi)| start < hi && lo < end);
    overlaps && !inside(start, end, ranges)
}

fn literal_overlap(low: &[u8], class: &str, policy: &DisclosurePolicy) -> bool {
    let mut overlapped = false;
    policy.each_literal(|name, literal| {
        if name == class {
            overlapped |= exact_find(low, literal).overlapped;
        }
    });
    overlapped
}

fn lowered(bytes: &[u8]) -> Vec<u8> {
    let mut low = bytes.to_vec();
    low.make_ascii_lowercase();
    low
}

fn count_reason(found: usize) -> &'static str {
    if found == 0 {
        "unused"
    } else {
        "count"
    }
}

fn overlaps_inside(hay: &[u8], needle: &[u8], start: usize) -> bool {
    if needle.len() < 2 {
        return false;
    }
    let limit = (start + needle.len() + needle.len() - 1).min(hay.len());
    find_from(&hay[start + 1..limit], needle, 0).is_some()
}

fn find_from(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= hay.len() || needle.len() > hay.len() - from {
        return None;
    }
    let last = needle.len() - 1;
    let mut shift = [needle.len(); 256];
    for (index, &byte) in needle[..last].iter().enumerate() {
        shift[usize::from(byte)] = last - index;
    }
    let mut offset = from;
    while offset + needle.len() <= hay.len() {
        let mut index = last;
        loop {
            if hay[offset + index] != needle[index] {
                break;
            }
            if index == 0 {
                return Some(offset);
            }
            index -= 1;
        }
        offset += shift[usize::from(hay[offset + last])];
    }
    None
}
