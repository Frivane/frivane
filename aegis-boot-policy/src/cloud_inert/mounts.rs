//! Narrow late-initramfs mount topology. Never authorize a network or overlay root.
use super::{need, Result};

pub(super) fn verify(raw: &[u8], root: &str) -> Result<()> {
    need(matches!(root, "/root" | "/sysroot"), "mounted_root_name")?;
    need(
        raw.is_ascii() && raw.len() <= 4 << 20 && raw.ends_with(b"\n"),
        "mount_encoding",
    )?;
    let text = std::str::from_utf8(raw).map_err(|_| "mount_encoding")?;
    let mut found = false;
    for line in text.lines() {
        let (left, right) = line.split_once(" - ").ok_or("mount_encoding")?;
        let left: Vec<_> = left.split_ascii_whitespace().collect();
        let right: Vec<_> = right.split_ascii_whitespace().collect();
        need(left.len() >= 6 && right.len() == 3, "mount_encoding")?;
        let point = left[4];
        // Escaped path components could otherwise hide a nested policy mount.
        need(!point.contains('\\'), "mount_path_escaped")?;
        if point == root {
            need(
                !found
                    && matches!(
                        right[0],
                        "ext2" | "ext3" | "ext4" | "xfs" | "btrfs" | "f2fs"
                    )
                    && right[1].starts_with("/dev/")
                    && !left[2].starts_with("0:"),
                "mounted_root_nonlocal",
            )?;
            found = true;
        } else if let Some(tail) = point
            .strip_prefix(root)
            .and_then(|tail| tail.strip_prefix('/'))
        {
            // Policy /etc, /usr and /var must be on the root filesystem. Only
            // the standard API trees moved by initramfs may be separate mounts.
            let first = tail.split('/').next().unwrap_or("");
            need(
                matches!(
                    (first, right[0]),
                    ("dev", "devtmpfs" | "devpts" | "tmpfs")
                        | ("proc", "proc")
                        | ("sys", "sysfs" | "cgroup2")
                        | ("run", "tmpfs")
                ),
                "mounted_policy_submount",
            )?;
        }
    }
    need(found, "mounted_root_missing")
}
