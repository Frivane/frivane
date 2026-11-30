//! Явный состав дополнения RPM; исходные помощники уже входят в поставку DEB.
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

pub const MANIFEST: &str = include_str!("../../../packaging/rpm/client-payload.tsv");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry<'a> {
    pub source: &'a str,
    pub relative: &'a str,
    pub destination: &'a str,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn clean(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.ends_with('/')
        && !path.contains("//")
        && path.split('/').all(|part| !matches!(part, "." | ".."))
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-@".contains(&b))
        && Path::new(path)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

pub fn entries(manifest: &str) -> io::Result<Vec<Entry<'_>>> {
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    for line in manifest.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<_> = line.split('\t').collect();
        if fields.len() != 3
            || !matches!(fields[0], "repo" | "rootfs")
            || !clean(fields[1])
            || !clean(fields[2])
            || !seen.insert(fields[2])
        {
            return Err(invalid("invalid or duplicate RPM payload row"));
        }
        result.push(Entry {
            source: fields[0],
            relative: fields[1],
            destination: fields[2],
        });
    }
    if result.is_empty() {
        return Err(invalid("empty RPM payload"));
    }
    Ok(result)
}

fn regular_beneath(root: &Path, relative: &str) -> io::Result<PathBuf> {
    let mut path = root.to_path_buf();
    for part in Path::new(relative).components() {
        path.push(part);
        if fs::symlink_metadata(&path)?.file_type().is_symlink() {
            return Err(invalid("symlink in RPM payload"));
        }
    }
    if !fs::metadata(&path)?.is_file() {
        return Err(invalid("RPM payload source is not regular"));
    }
    Ok(path)
}

fn source_path(entry: &Entry<'_>, rootfs: &Path, repo: &Path) -> io::Result<PathBuf> {
    regular_beneath(
        if entry.source == "rootfs" {
            rootfs
        } else {
            repo
        },
        entry.relative,
    )
}

fn private_directory(path: &str) -> bool {
    path == "usr/local/lib/aegis"
        || path.starts_with("usr/local/lib/aegis/")
        || path == "usr/share/aegis"
        || path.starts_with("usr/share/aegis/")
}

pub fn spec_entries(rows: &[Entry<'_>]) -> String {
    let mut directories = BTreeSet::new();
    for entry in rows {
        let mut parent = Path::new(entry.destination).parent();
        while let Some(path) = parent {
            let name = path.to_str().expect("manifest paths are ASCII");
            if private_directory(name) {
                directories.insert(format!("%dir /{name}"));
            }
            parent = path.parent();
        }
    }
    directories
        .into_iter()
        .chain(rows.iter().map(|entry| format!("/{}", entry.destination)))
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn stage(rootfs: &Path, repo: &Path, destination: &Path) -> io::Result<String> {
    let rows = entries(MANIFEST)?;
    // Проверяем весь вход до первой записи в частное дерево сборки.
    let sources = rows
        .iter()
        .map(|e| source_path(e, rootfs, repo))
        .collect::<io::Result<Vec<_>>>()?;
    for (entry, source) in rows.iter().zip(sources) {
        let target = destination.join(entry.destination);
        fs::create_dir_all(target.parent().ok_or_else(|| invalid("missing parent"))?)?;
        if target.symlink_metadata().is_ok() {
            return Err(invalid("RPM payload destination already exists"));
        }
        fs::copy(source, &target)?;
        // Режимы rootfs сохраняются; install.sh и парсер рядом повторяют DEB.
        if entry.source == "repo" {
            set_mode(
                &target,
                if entry.relative == "install.sh" {
                    0o755
                } else {
                    0o500
                },
            )?;
        }
    }
    let spec = spec_entries(&rows);
    for directory in spec.lines().filter_map(|line| line.strip_prefix("%dir /")) {
        set_mode(&destination.join(directory), 0o755)?;
    }
    Ok(spec)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) -> io::Result<()> {
    Err(invalid("RPM staging requires Unix permissions"))
}

pub fn verify(rootfs: &Path, repo: &Path, extracted: &Path) -> io::Result<()> {
    for entry in entries(MANIFEST)? {
        let source = source_path(&entry, rootfs, repo)?;
        let target = regular_beneath(extracted, entry.destination)?;
        if fs::read(&source)? != fs::read(&target)? {
            return Err(invalid("final RPM client payload byte mismatch"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let expected = if entry.source == "rootfs" {
                fs::metadata(source)?.permissions().mode() & 0o7777
            } else if entry.relative == "install.sh" {
                0o755
            } else {
                0o500
            };
            if fs::metadata(target)?.permissions().mode() & 0o7777 != expected {
                return Err(invalid("final RPM client payload mode mismatch"));
            }
        }
    }
    Ok(())
}
