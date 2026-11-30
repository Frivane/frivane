use super::{fault::Fault, fsops::Dir, native_util, pack::Node};
use crate::{sha256, Error, Result};
use serde::{Deserialize, Serialize};
use std::{fs, os::unix::fs::MetadataExt, path::Path};

const UNIT:&str="[Unit]\nDescription=AEGIS initramfs boot observation\nDefaultDependencies=no\nFailureAction=reboot-force\nJobTimeoutSec=120\nJobTimeoutAction=reboot-force\nRequires=initrd-root-fs.target\nAfter=initrd-root-fs.target systemd-udev-trigger.service\nBefore=initrd-switch-root.service\n[Service]\nType=oneshot\nExecStart=/usr/lib/aegis/alma-boot-marker marker\nRemainAfterExit=yes\n";
const REQUIRE: &str =
    "[Unit]\nRequires=aegis-alma-boot-marker.service\nAfter=aegis-alma-boot-marker.service\n";
const FILES: &[&str] = &[
    "/etc/aegis-boot",
    "/etc/aegis-boot/nonce",
    "/usr/lib/aegis/alma-boot-marker",
    "/usr/lib/systemd/system/aegis-alma-boot-marker.service",
    "/usr/lib/systemd/system/initrd-switch-root.service.d",
    "/usr/lib/systemd/system/initrd-switch-root.service.d/90-aegis-marker.conf",
];
// switch-root moves the old root onto /run/initramfs and would hide a file there.
const OBSERVATION_DIR: &str = "/run/aegis-alma";
const OBSERVATION_LEAF: &str = "boot-observation.json";

fn observation_place() -> Result<(&'static str, &'static str)> {
    let (parent, name) = OBSERVATION_DIR.rsplit_once('/').ok_or(Error::Format)?;
    if parent != "/run" || name.is_empty() || name == "." || name == ".." || name == "initramfs" {
        return Err(Error::Boot);
    }
    Ok((parent, name))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Observation {
    pub schema: u32,
    pub nonce: String,
    pub boot_id: String,
    pub kernel: String,
    pub helper_sha256: String,
}

pub(crate) fn owned(path: &str) -> bool {
    FILES.contains(&path)
}

pub(crate) fn entries(nonce: &str, exe: &[u8]) -> Result<Vec<Node>> {
    if !native_util::hex64(nonce) || exe.is_empty() || exe.len() > 16 << 20 {
        return Err(Error::Format);
    }
    Ok(vec![
        Node {
            path: FILES[0].into(),
            mode: 0o040700,
            data: Vec::new(),
        },
        Node {
            path: FILES[1].into(),
            mode: 0o100600,
            data: format!("{nonce}\n").into_bytes(),
        },
        Node {
            path: FILES[2].into(),
            mode: 0o100700,
            data: exe.to_vec(),
        },
        Node {
            path: FILES[3].into(),
            mode: 0o100644,
            data: UNIT.as_bytes().into(),
        },
        Node {
            path: FILES[4].into(),
            mode: 0o040755,
            data: Vec::new(),
        },
        Node {
            path: FILES[5].into(),
            mode: 0o100644,
            data: REQUIRE.as_bytes().into(),
        },
    ])
}

fn magic(path: &std::ffi::CStr) -> Result<u64> {
    let mut m = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::statfs(path.as_ptr(), m.as_mut_ptr()) } != 0 {
        return Err(Error::Io);
    }
    Ok(unsafe { m.assume_init() }.f_type as u64)
}

pub(crate) fn run() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(Error::Ownership);
    }
    let a = fs::metadata("/")?;
    let b = fs::metadata("/proc/1/root")?;
    if (a.dev(), a.ino()) != (b.dev(), b.ino())
        || !matches!(magic(c"/")?, 0x01021994 | 0x858458f6)
        || magic(c"/sysroot")? != 0x58465342
    {
        return Err(Error::Boot);
    }
    let nonce = Dir::open(Path::new("/etc/aegis-boot"))?
        .read("nonce", 65)?
        .0;
    let nonce = String::from_utf8(nonce)
        .map_err(|_| Error::Format)?
        .trim()
        .to_string();
    if !native_util::hex64(&nonce) {
        return Err(Error::Boot);
    }
    let cmdline = native_util::proc_text("/proc/cmdline", 8192)?;
    super::local_cmdline(&cmdline)?;
    if !cmdline
        .split_whitespace()
        .any(|s| s == format!("aegis.nonce={nonce}"))
    {
        return Err(Error::Boot);
    }
    let interfaces = fs::read_dir("/sys/class/net")?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    if interfaces.len() != 1 || interfaces[0] != "lo" {
        return Err(Error::Boot);
    }
    let kernel = native_util::uname()?;
    let observation = Observation {
        schema: 1,
        nonce,
        boot_id: native_util::boot_id()?,
        kernel,
        helper_sha256: sha256(&native_util::self_bytes()?),
    };
    let (parent, name) = observation_place()?;
    let run = Dir::open(Path::new(parent))?;
    let d = if run.absent(name)? {
        run.mkdir(name, &mut Fault::default())?
    } else {
        run.child(name)?
    };
    d.create(
        OBSERVATION_LEAF,
        &serde_json::to_vec(&observation).map_err(|_| Error::Format)?,
        0o600,
        &mut Fault::default(),
    )?;
    Ok(())
}

pub(crate) fn read() -> Result<Observation> {
    let (parent, name) = observation_place()?;
    let d = Dir::open(Path::new(parent))?.child(name)?;
    let (b, stamp) = d.read(OBSERVATION_LEAF, 4096)?;
    if stamp.mode & 0o777 != 0o600 {
        return Err(Error::Ownership);
    }
    let o: Observation = serde_json::from_slice(&b).map_err(|_| Error::Format)?;
    if o.schema != 1
        || !native_util::hex64(&o.nonce)
        || !native_util::hex64(&o.helper_sha256)
        || !super::uuid(&o.boot_id)
        || !native_util::kernel(&o.kernel)
    {
        return Err(Error::Boot);
    }
    Ok(o)
}

#[cfg(test)]
#[path = "marker_tests.rs"]
mod tests;
