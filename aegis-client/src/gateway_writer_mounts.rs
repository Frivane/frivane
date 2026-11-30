//! Linux mountinfo interpretation matching the protected writer's self-bind policy.
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

struct Mount {
    device: String,
    root: PathBuf,
    point: PathBuf,
}

fn unescape(text: &str) -> Result<PathBuf> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            decoded.push(bytes[i]);
            i += 1;
            continue;
        }
        let escape = bytes.get(i..i + 4).context("mount escape truncated")?;
        decoded.push(match escape {
            b"\\040" => b' ',
            b"\\011" => b'\t',
            b"\\012" => b'\n',
            b"\\134" => b'\\',
            _ => anyhow::bail!("mount escape refused"),
        });
        i += 4;
    }
    Ok(PathBuf::from(String::from_utf8(decoded)?))
}

pub(super) fn generation(path: &Path, raw: &[u8]) -> Result<String> {
    ensure!(
        !raw.is_empty() && raw.len() <= 1024 * 1024,
        "mount inventory bound refused"
    );
    let mut rows = Vec::new();
    for line in std::str::from_utf8(raw)?.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        ensure!(
            fields.len() >= 10 && fields.contains(&"-") && fields[4].starts_with('/'),
            "mount inventory malformed"
        );
        rows.push(Mount {
            device: fields[2].into(),
            root: unescape(fields[3])?,
            point: unescape(fields[4])?,
        });
    }
    for row in &rows {
        if row.point == path {
            let containing = rows
                .iter()
                .filter(|parent| parent.point != path && path.starts_with(&parent.point))
                .max_by_key(|parent| parent.point.components().count())
                .context("mount containing directory absent")?;
            let expected = containing.root.join(path.strip_prefix(&containing.point)?);
            ensure!(
                row.device == containing.device && row.root == expected,
                "identity mount is an alias, not the exact self-bind"
            );
        } else {
            ensure!(
                !(path.starts_with(&row.point)
                    && row.point != Path::new("/var/lib")
                    && row.point.starts_with("/var/lib")),
                "identity ancestry has a mounted alias"
            );
        }
    }
    Ok(hex::encode(Sha256::digest(raw)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f32_mount_alias_refuses_but_exact_same_device_self_bind_is_admitted() {
        let base = "1 0 8:1 / / rw - ext4 /dev/root rw\n";
        let path = Path::new("/var/lib/identity/device");
        assert!(generation(path, base.as_bytes()).is_ok());
        let self_bind = format!("{base}2 1 8:1 /var/lib/identity/device /var/lib/identity/device rw - ext4 /dev/root rw\n");
        assert!(generation(path, self_bind.as_bytes()).is_ok());
        let alias = self_bind.replace("8:1 /var/lib/identity/device", "8:1 /other");
        assert!(generation(path, alias.as_bytes()).is_err());
        let foreign_device = self_bind.replace("2 1 8:1", "2 1 8:2");
        assert!(generation(path, foreign_device.as_bytes()).is_err());
        let parent_alias =
            format!("{base}2 1 8:1 /other /var/lib/identity rw - ext4 /dev/root rw\n");
        assert!(generation(path, parent_alias.as_bytes()).is_err());
    }

    #[test]
    fn f32_mount_parser_rejects_unknown_escapes_and_empty_or_oversized_inventory() {
        assert!(unescape(r"/var/lib/name\040space")
            .unwrap()
            .ends_with("name space"));
        assert!(unescape(r"/var/lib/name\999space").is_err());
        assert!(generation(Path::new("/var/lib/id"), b"").is_err());
        assert!(generation(Path::new("/var/lib/id"), &vec![b'x'; 1024 * 1024 + 1]).is_err());
    }
}
