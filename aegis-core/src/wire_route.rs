//! Per-install opaque mounts, never a replacement for device authentication.
pub fn valid(path: &str) -> bool {
    (17..=257).contains(&path.len())
        && path.starts_with('/')
        && !path.to_ascii_lowercase().contains("aegis")
        && path[1..]
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'/'))
        && !path.contains("//")
}

#[cfg(test)]
#[path = "wire_route_tests.rs"]
mod tests;
