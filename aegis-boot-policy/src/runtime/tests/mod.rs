use super::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;

#[cfg(target_arch = "x86_64")]
mod debian_tests;
mod dracut_tests;
mod elf_tests;
pub(in crate::runtime) mod held_tests;
mod helper_tests;
mod inherited_tests;
mod internal_crash_tests;
mod owner_tests;
mod receipt_tests;
mod source_race_tests;
mod store_tests;

std::thread_local! {
    static SOURCE_STEP: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
}

pub(super) fn source_step() {
    SOURCE_STEP.with(|slot| {
        if let Some(action) = slot.borrow_mut().take() {
            action();
        }
    });
}

std::thread_local! {
    static INTERNAL_TARGET: std::cell::RefCell<Option<(&'static str, usize, usize)>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn internal_step(label: &str) {
    INTERNAL_TARGET.with(|slot| {
        if let Some((target, ordinal, seen)) = slot.borrow_mut().as_mut() {
            if *target == label {
                *seen += 1;
                if *seen == *ordinal {
                    unsafe { libc::_exit(77) };
                }
            }
        }
    });
}

pub(in crate::runtime) fn runtime_raw() -> Vec<u8> {
    use std::process::Command;
    use std::sync::OnceLock;
    static PROBE: OnceLock<(tempfile::TempDir, std::path::PathBuf)> = OnceLock::new();
    let (_, binary) = PROBE.get_or_init(|| {
        let target = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../target");
        fs::create_dir_all(&target).unwrap();
        let directory = tempfile::Builder::new().prefix("runtime-probe-").tempdir_in(target).unwrap();
        let source = directory.path().join("probe.c");
        let binary = directory.path().join("probe");
        fs::write(&source, format!(r#"#include <stdio.h>
#include <string.h>
int main(int n, char **v) {{
 if (n == 6 && !strcmp(v[1], "profile") && !strcmp(v[2], "boot-policy-removal") &&
     !strcmp(v[3], "admit-bound") && !strcmp(v[4], "--channel-fd")) {{
   puts("ready"); fflush(stdout); getchar(); return 0;
 }}
 if (n != 4 || strcmp(v[1], "profile") || strcmp(v[2], "boot-policy-removal") || strcmp(v[3], "runtime-version")) return 2;
 puts("{}"); return 0;
}}
"#, crate::RUNTIME_PROTOCOL)).unwrap();
        let output = Command::new("/usr/bin/cc").env_clear().env("PATH", "/usr/bin:/bin")
            .args(["-o"]).arg(&binary).arg(&source).output().unwrap();
        assert!(output.status.success(), "C protocol fixture did not compile");
        (directory, binary)
    });
    fs::read(binary).unwrap()
}

const BOOT_ID: &str = "12345678-abcd-abcd-abcd-123456789abc";

pub(in crate::runtime) struct Fixture(tempfile::TempDir);

impl Fixture {
    pub(in crate::runtime) fn new() -> Self {
        let value = Self(tempfile::tempdir().unwrap());
        fs::create_dir(value.path("/run")).unwrap();
        let mut owned = serde_json::Map::new();
        for path in state::CLASSIC_FILES {
            let mode = if path.ends_with("/initrd-classic-source.json") {
                0o600
            } else {
                0o755
            };
            value.put(path, b"public owner fixture\n", mode);
            owned.insert(path.to_string(), digest(b"public owner fixture\n").into());
        }
        let raw = serde_json::to_vec(&serde_json::json!({
            "schema":"aegis_initrd_policy_owner_v1", "boot_profile":if cfg!(target_arch="aarch64") { "initramfs-tools-0.142ubuntu25.8-arm64-local-v1" } else { "initramfs-tools-0.142ubuntu25.8-amd64-local-v1" },
            "phase":"active", "applied_boot_id":BOOT_ID, "owned":owned,
            "detector":{}, "before":{}, "images":{}, "backups":{},
            "history":{"keep":[1, true, null, "public"]}
        })).unwrap();
        value.put(state::MANIFEST, &raw, 0o600);
        fs::set_permissions(
            value.path("/var/lib/aegis-install/boot-backup"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        value.put(crate::lease::LOCKS[2], b"", 0o600);
        value
    }
    pub(in crate::runtime) fn path(&self, logical: &str) -> std::path::PathBuf {
        self.0.path().join(&logical[1..])
    }
    pub(in crate::runtime) fn root(&self) -> Root {
        Root::fixture(self.0.path())
    }
    pub(in crate::runtime) fn put(&self, logical: &str, raw: &[u8], mode: u32) {
        let path = self.path(logical);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        if path.exists() {
            fs::remove_file(&path).unwrap();
        }
        fs::write(&path, raw).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }
    fn owner_raw(&self) -> Vec<u8> {
        fs::read(self.path(state::MANIFEST)).unwrap()
    }
    fn owner_sha(&self) -> String {
        digest(&self.owner_raw())
    }
    fn source(&self, raw: &[u8]) -> File {
        self.put("/source.elf", raw, 0o555);
        File::open(self.path("/source.elf")).unwrap()
    }
    pub(in crate::runtime) fn provision(&self, source: &File, expected: &str) -> stdio::Result<()> {
        provision_with(
            &self.root(),
            source.as_raw_fd(),
            expected,
            &self.owner_sha(),
            false,
            |_| Ok(()),
        )
    }
}

pub(in crate::runtime) fn elf_raw(dynamic: bool) -> Vec<u8> {
    let mut raw = vec![0u8; 4096];
    raw[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    raw[16..18].copy_from_slice(&2u16.to_le_bytes());
    let machine: u16 = if cfg!(target_arch = "aarch64") {
        183
    } else {
        62
    };
    raw[18..20].copy_from_slice(&machine.to_le_bytes());
    raw[20..24].copy_from_slice(&1u32.to_le_bytes());
    raw[24..32].copy_from_slice(&0x400300u64.to_le_bytes());
    raw[32..40].copy_from_slice(&64u64.to_le_bytes());
    raw[52..54].copy_from_slice(&64u16.to_le_bytes());
    raw[54..56].copy_from_slice(&56u16.to_le_bytes());
    raw[56..58].copy_from_slice(&(if dynamic { 3u16 } else { 1u16 }).to_le_bytes());
    segment(&mut raw, 0, 1, 5, 0, 0x400000, 4096, 4096);
    if dynamic {
        let interpreter: &[u8] = if cfg!(target_arch = "aarch64") {
            b"/lib/ld-linux-aarch64.so.1\0"
        } else {
            b"/lib64/ld-linux-x86-64.so.2\0"
        };
        raw[320..320 + interpreter.len()].copy_from_slice(interpreter);
        segment(
            &mut raw,
            1,
            3,
            4,
            320,
            0x400140,
            interpreter.len() as u64,
            interpreter.len() as u64,
        );
        segment(&mut raw, 2, 2, 4, 512, 0x400200, 80, 80);
        raw[512..520].copy_from_slice(&5u64.to_le_bytes());
        raw[520..528].copy_from_slice(&0x400800u64.to_le_bytes());
        raw[528..536].copy_from_slice(&10u64.to_le_bytes());
        raw[536..544].copy_from_slice(&64u64.to_le_bytes());
        raw[544..552].copy_from_slice(&1u64.to_le_bytes());
        raw[2048..2058].copy_from_slice(b"libc.so.6\0");
    }
    let protocol = crate::RUNTIME_PROTOCOL.as_bytes();
    raw[3500..3500 + protocol.len()].copy_from_slice(protocol);
    raw
}

#[allow(clippy::too_many_arguments)]
fn segment(
    raw: &mut [u8],
    index: usize,
    kind: u32,
    flags: u32,
    offset: u64,
    address: u64,
    size: u64,
    memory: u64,
) {
    let base = 64 + index * 56;
    for (at, value) in [(0, kind), (4, flags)] {
        raw[base + at..base + at + 4].copy_from_slice(&value.to_le_bytes());
    }
    for (at, value) in [(8, offset), (16, address), (32, size), (40, memory)] {
        raw[base + at..base + at + 8].copy_from_slice(&value.to_le_bytes());
    }
}
