//! Strict late gate. Inspection's rc0 never authorizes a switch-root transition.
//! The caller remains responsible for a verified whole image and parent hold.
use super::{boot, collect, frozen, need, Result};
use crate::debian13::{process, reader::Reader};
use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;

fn boot_id() -> Result<String> {
    let raw = collect::proc_read("/proc/sys/kernel/random/boot_id", 37)?;
    let value = std::str::from_utf8(&raw).map_err(|_| "boot_identity")?;
    let value = value.strip_suffix('\n').ok_or("boot_identity")?;
    need(crate::lexical::uuid(value), "boot_identity")?;
    Ok(value.into())
}

fn mapped(reader: &mut Reader, closure: &frozen::Closure, raw: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(raw).map_err(|_| "closure_mapping")?;
    let mut seen = BTreeSet::new();
    for (count, line) in text.lines().enumerate() {
        need(count < 4096, "closure_mapping")?;
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        need(fields.len() >= 5, "closure_mapping")?;
        if !fields[1].contains('x') {
            continue;
        }
        if fields.len() == 6
            && matches!(fields[5], "[vdso]" | "[vsyscall]")
            && fields[3] == "00:00"
            && fields[4] == "0"
        {
            continue;
        }
        need(
            fields.len() == 6 && closure.files.contains_key(fields[5]),
            "closure_mapping",
        )?;
        let file = reader
            .checked_file(fields[5], 0o755)
            .map_err(|_| "closure_mapping")?;
        let meta = file.metadata().map_err(|_| "closure_mapping")?;
        let (major, minor) = fields[3].split_once(':').ok_or("closure_mapping")?;
        need(
            fields[4].parse::<u64>().ok() == Some(meta.ino())
                && u64::from_str_radix(major, 16).ok() == Some(libc::major(meta.dev()) as u64)
                && u64::from_str_radix(minor, 16).ok() == Some(libc::minor(meta.dev()) as u64),
            "closure_mapping",
        )?;
        seen.insert(fields[5].to_owned());
    }
    need(
        seen.contains(frozen::PROGRAM) && seen.contains(frozen::LOADER),
        "closure_mapping",
    )
}

pub(super) fn run(classic: bool, nonce: &str) -> Result<boot::Marker> {
    need(
        unsafe { libc::geteuid() } == 0 && unsafe { libc::getegid() } == 0,
        "root_required",
    )?;
    need(boot::hex(nonce), "image_nonce")?;
    // A timeout terminates this child; the parent must hold on every nonzero
    // status. It never needs a timeout ELF from the mounted root or the image.
    need(
        unsafe { libc::signal(libc::SIGALRM, libc::SIG_DFL) } != libc::SIG_ERR,
        "gate_timeout",
    )?;
    unsafe { libc::alarm(60) };
    struct Alarm;
    impl Drop for Alarm {
        fn drop(&mut self) {
            unsafe { libc::alarm(0) };
        }
    }
    let _alarm = Alarm;
    need(
        !std::env::vars_os().any(|(key, _)| {
            let key = key.to_string_lossy();
            key.starts_with("LD_")
                || matches!(
                    key.as_ref(),
                    "GCONV_PATH" | "GLIBC_TUNABLES" | "LOCPATH" | "NLSPATH"
                )
        }),
        "loader_environment",
    )?;
    let namespaces = process::namespace().map_err(|_| "gate_namespace")?;
    process::quiet_network().map_err(|_| "gate_early_network")?;
    let mut reader = Reader::boot().map_err(|_| "closure_read")?;
    need(
        reader
            .read("/etc/aegis-initrd-id", 65, 0o644)
            .map_err(|_| "image_nonce")?
            == format!("{nonce}\n").as_bytes(),
        "image_nonce",
    )?;
    let (closure, hash) = frozen::verify(&mut reader)?;
    let maps = collect::proc_read("/proc/self/maps", 1 << 20)?;
    mapped(&mut reader, &closure, &maps)?;
    let boot = boot_id()?;
    let mut marker = None;
    let mut evidence = super::Evidence::new("mounted_root");
    collect::mounted_with(
        &mut evidence,
        if classic { "/root" } else { "/sysroot" },
        |facts| {
            let value =
                boot::Marker::new(&boot, nonce, &hash, super::observed(facts.clone(), Ok(())))?;
            reader.revalidate().map_err(|_| "closure_changed")?;
            // Addresses may change during allocations; revalidate executable objects.
            mapped(
                &mut reader,
                &closure,
                &collect::proc_read("/proc/self/maps", 1 << 20)?,
            )?;
            need(boot_id()? == boot, "boot_identity")?;
            process::revalidate_namespace(&namespaces).map_err(|_| "gate_namespace")?;
            process::quiet_network().map_err(|_| "gate_early_network")?;
            boot::publish(&value)?;
            marker = Some(value);
            Ok(())
        },
    )?;
    reader.revalidate().map_err(|_| "closure_changed")?;
    marker.ok_or("boot_marker_write")
}
