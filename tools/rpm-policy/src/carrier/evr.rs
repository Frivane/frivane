//! RPM epoch/version/release order, including the 4.16 tilde and caret rules.
use std::cmp::Ordering;

pub fn cmp(
    epoch_a: u32,
    ver_a: &str,
    rel_a: &str,
    epoch_b: u32,
    ver_b: &str,
    rel_b: &str,
) -> Ordering {
    epoch_a
        .cmp(&epoch_b)
        .then_with(|| segment(ver_a, ver_b))
        .then_with(|| segment(rel_a, rel_b))
}

pub fn segment(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let a = a.as_bytes();
    let b = b.as_bytes();
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() || j < b.len() {
        i = skip_separator(a, i);
        j = skip_separator(b, j);
        match marker(a, b, i, j) {
            Marker::Order(order) => return order,
            Marker::Advance(next_i, next_j) => {
                i = next_i;
                j = next_j;
                continue;
            }
            Marker::Plain => {}
        }
        if i >= a.len() || j >= b.len() {
            break;
        }
        let numeric = a[i].is_ascii_digit();
        let (end_a, end_b) = if numeric {
            (
                take(a, i, u8::is_ascii_digit),
                take(b, j, u8::is_ascii_digit),
            )
        } else {
            (
                take(a, i, u8::is_ascii_alphabetic),
                take(b, j, u8::is_ascii_alphabetic),
            )
        };
        if end_a == i {
            return Ordering::Less;
        }
        if end_b == j {
            return if numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let order = if numeric {
            let left = trim_zero(&a[i..end_a]);
            let right = trim_zero(&b[j..end_b]);
            left.len().cmp(&right.len()).then_with(|| left.cmp(right))
        } else {
            a[i..end_a].cmp(&b[j..end_b])
        };
        if order != Ordering::Equal {
            return order;
        }
        i = end_a;
        j = end_b;
    }
    if i >= a.len() && j >= b.len() {
        Ordering::Equal
    } else if i >= a.len() {
        Ordering::Less
    } else {
        Ordering::Greater
    }
}

enum Marker {
    Order(Ordering),
    Advance(usize, usize),
    Plain,
}

fn marker(a: &[u8], b: &[u8], i: usize, j: usize) -> Marker {
    if at(a, i, b'~') || at(b, j, b'~') {
        if !at(a, i, b'~') {
            return Marker::Order(Ordering::Greater);
        }
        if !at(b, j, b'~') {
            return Marker::Order(Ordering::Less);
        }
        return Marker::Advance(i + 1, j + 1);
    }
    if at(a, i, b'^') || at(b, j, b'^') {
        if i >= a.len() {
            return Marker::Order(Ordering::Less);
        }
        if j >= b.len() {
            return Marker::Order(Ordering::Greater);
        }
        if a[i] != b'^' {
            return Marker::Order(Ordering::Greater);
        }
        if b[j] != b'^' {
            return Marker::Order(Ordering::Less);
        }
        return Marker::Advance(i + 1, j + 1);
    }
    Marker::Plain
}

fn skip_separator(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len()
        && !bytes[index].is_ascii_alphanumeric()
        && bytes[index] != b'~'
        && bytes[index] != b'^'
    {
        index += 1;
    }
    index
}

fn at(bytes: &[u8], index: usize, needle: u8) -> bool {
    bytes.get(index) == Some(&needle)
}

fn take(bytes: &[u8], start: usize, class: fn(&u8) -> bool) -> usize {
    let mut end = start;
    while end < bytes.len() && class(&bytes[end]) {
        end += 1;
    }
    end
}

fn trim_zero(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    while start < bytes.len() && bytes[start] == b'0' {
        start += 1;
    }
    &bytes[start..]
}
