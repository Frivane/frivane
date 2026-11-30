//! Monotonic package identity is independent of human version labels.
pub fn admit_build(
    build: u64,
    manifest: &str,
    floor: Option<(u64, &str)>,
) -> Result<(), &'static str> {
    if build == 0
        || manifest.len() != 64
        || !manifest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("invalid signed build identity");
    }
    if let Some((previous, digest)) = floor {
        if build < previous {
            return Err("package downgrade refused");
        }
        if build == previous && manifest != digest {
            return Err("same-build package identity changed");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ownserver_os09_downgrade_and_same_build_equivocation_are_refused() {
        let old = "ab".repeat(32);
        let current = "cd".repeat(32);
        assert!(admit_build(0, &old, None).is_err());
        assert!(admit_build(9, &old, Some((10, &current))).is_err());
        assert!(admit_build(10, &old, Some((10, &current))).is_err());
        assert!(admit_build(10, &current, Some((10, &current))).is_ok());
        assert!(admit_build(11, &old, Some((10, &current))).is_ok());
    }
}
