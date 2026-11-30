use super::process::{read, Process};
use crate::{
    files::{generation, identity, Root},
    inherited,
    lease::LOCKS,
    need, refused, state,
};
use serde::Deserialize;
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::OpenOptionsExt;

const LABEL: &str = "/memfd:aegis-removal-writer-v1 (deleted)";

fn open(path: impl AsRef<std::path::Path>) -> io::Result<File> {
    File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    schema: String,
    pid: i32,
    source_fd: i32,
}

fn descriptors(process: &Process) -> io::Result<Vec<i32>> {
    let mut result = Vec::new();
    for entry in fs::read_dir(process.path("fd"))? {
        need(result.len() < 256)?;
        result.push(
            entry?
                .file_name()
                .to_str()
                .ok_or_else(refused)?
                .parse()
                .map_err(|_| refused())?,
        );
    }
    Ok(result)
}

fn readonly(process: &Process, descriptor: i32) -> io::Result<String> {
    need(descriptor >= 3)?;
    let raw = String::from_utf8(read(process.path(&format!("fdinfo/{descriptor}")), 4096)?)
        .map_err(|_| refused())?;
    let flags = raw
        .lines()
        .filter_map(|line| line.strip_prefix("flags:\t"))
        .collect::<Vec<_>>();
    need(flags.len() == 1)?;
    let flags = i32::from_str_radix(flags[0], 8).map_err(|_| refused())?;
    need(flags & (libc::O_ACCMODE | libc::O_PATH) == 0)?;
    Ok(raw)
}

fn source(
    root: &Root,
    process: &Process,
    source_fd: i32,
    expected: &str,
    path: &str,
) -> io::Result<()> {
    readonly(process, source_fd)?;
    let file_path = process.path(&format!("fd/{source_fd}"));
    let source = open(&file_path)?;
    let before = source.metadata()?;
    need(
        (before.uid(), before.gid()) == root.owner_ids()
            && before.is_file()
            && before.nlink() <= 1
            && before.mode() & 0o7022 == 0
            && before.size() > 0
            && before.size() <= 4 << 20,
    )?;
    let link = fs::read_link(&file_path)?;
    if before.nlink() == 0 {
        need(link.to_str() == Some(&format!("{path} (deleted)")))?;
    } else {
        need(
            link.to_str() == Some(path)
                && identity(&before) == identity(&fs::symlink_metadata(path)?),
        )?;
    }
    need(
        super::super::hash(&source)? == expected
            && generation(&before) == generation(&source.metadata()?),
    )
}

pub(super) fn helper(root: &Root, process: &Process, expected: &str) -> io::Result<()> {
    let path = process.helper_path()?;
    let mut found = 0;
    for fd in descriptors(process)? {
        let name = process.path(&format!("fd/{fd}"));
        if fs::read_link(&name).ok().as_deref() != Some(std::path::Path::new(LABEL)) {
            continue;
        }
        let proof = open(name)?;
        let metadata = proof.metadata()?;
        let seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        need(
            (metadata.uid(), metadata.gid()) == root.owner_ids()
                && metadata.is_file()
                && metadata.nlink() == 0
                && metadata.mode() & 0o7777 == 0o400
                && metadata.size() <= 4096
                && unsafe { libc::fcntl(proof.as_raw_fd(), libc::F_GET_SEALS) } == seals,
        )?;
        let raw = read(process.path(&format!("fd/{fd}")), 4096)?;
        let proof: Proof = serde_json::from_slice(&raw).map_err(|_| refused())?;
        need(
            proof.schema == "aegis_boot_policy_writer_v1"
                && proof.pid == process.pid
                && proof.source_fd != fd,
        )?;
        source(root, process, proof.source_fd, expected, path)?;
        found += 1;
    }
    need(found == 1)?;
    process.stable()
}

pub(super) fn locks(root: &Root, process: &Process) -> io::Result<()> {
    let named = LOCKS
        .iter()
        .map(|path| root.open(path)?.metadata())
        .collect::<io::Result<Vec<_>>>()?;
    let guard = root.open(state::GUARD)?.metadata()?;
    let mut held = [false; 3];
    let mut state_found = false;
    for fd in descriptors(process)? {
        let path = process.path(&format!("fd/{fd}"));
        let Ok(metadata) = fs::metadata(&path) else {
            continue;
        };
        if identity(&metadata) != identity(&guard)
            && !named
                .iter()
                .any(|expected| identity(&metadata) == identity(expected))
        {
            continue;
        }
        let Ok(file) = open(path) else {
            continue;
        };
        let metadata = file.metadata()?;
        if identity(&metadata) == identity(&guard) {
            root.trusted(&metadata, false)?;
            readonly(process, fd)?;
            state_found = true;
        }
        for (index, expected) in named.iter().enumerate() {
            if identity(&metadata) != identity(expected) {
                continue;
            }
            root.trusted(&metadata, false)?;
            let raw = String::from_utf8(read(process.path(&format!("fdinfo/{fd}")), 4096)?)
                .map_err(|_| refused())?;
            if index != 0 {
                readonly(process, fd)?;
            }
            inherited::exclusive_text(&raw, &metadata)?;
            held[index] = true;
        }
    }
    need(held == [true; 3] && state_found)?;
    for (path, original) in LOCKS.iter().zip(&named) {
        need(identity(&root.open(path)?.metadata()?) == identity(original))?;
    }
    need(identity(&root.open(state::GUARD)?.metadata()?) == identity(&guard))?;
    process.stable()
}
