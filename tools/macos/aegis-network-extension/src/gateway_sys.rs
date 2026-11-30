//! B-06 macOS LAN gateway, step G4: the root helper's [`System`] on macOS.
//!
//! - `pfctl`: `/sbin/pfctl` with a fixed argument vector and the rules on
//!   stdin, an empty environment, no shell, bounded output and a timeout.
//! - sysctl: `sysctlbyname` for `kern.osversion` and the two forwarding
//!   values (no `sysctl(8)` process).
//! - interfaces: `getifaddrs`; the primary interface from one `RTM_GET`
//!   of the IPv4 default route on a routing socket.
//! - files: `/Library/Application Support/AEGIS/` only, root-owned and not
//!   group or world writable, written atomically (temporary file, fsync,
//!   rename, directory fsync), read without following links.
//! - the provider: `provider_xpc::query_provider_gateway`.
use crate::gateway_helper::{PfOutput, Stored, System, TunnelView};
use crate::gateway_journal::Forwarding;
use crate::gateway_scope::{sharing_bridge, InterfaceView};
use crate::gateway_wire::{HeartbeatReport, HeartbeatRequest};
use std::{
    ffi::CStr,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// The helper's directory.
pub const STATE_DIR: &str = "/Library/Application Support/AEGIS";
pub const SCOPE_FILE: &str = "gateway.json";
pub const CAPABILITY_FILE: &str = "gateway-capability.json";
pub const JOURNAL_FILE: &str = "gateway-journal.json";
const PROVIDER_MARKER_FILE: &str = "aegis-gateway-enabled-v1";
const PROVIDER_MARKER: &[u8] = b"aegis_gateway_enabled_v1\n";
/// Any file the helper reads is at most this large.
const MAX_FILE_BYTES: u64 = 65_536;
/// pfctl output kept per stream.
const MAX_PFCTL_OUTPUT: usize = 256 * 1024;
/// One pfctl run, at most.
const PFCTL_TIMEOUT: Duration = Duration::from_secs(10);

pub struct NativeSystem {
    dir: PathBuf,
}

impl Default for NativeSystem {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeSystem {
    pub fn new() -> Self {
        Self {
            dir: PathBuf::from(STATE_DIR),
        }
    }

    fn path(&self, file: Stored) -> PathBuf {
        self.dir.join(match file {
            Stored::Journal => JOURNAL_FILE,
            Stored::Scope => SCOPE_FILE,
            Stored::Capability => CAPABILITY_FILE,
        })
    }

    /// The state directory exists, is a real directory owned by root and
    /// is writable by root only; created 0755 when absent.
    fn directory(&self) -> Result<(), &'static str> {
        match fs::symlink_metadata(&self.dir) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&self.dir).map_err(|_| "state_dir_create_failed")?;
                fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o755))
                    .map_err(|_| "state_dir_create_failed")?;
            }
            Err(_) => return Err("state_dir_unreadable"),
            Ok(_) => {}
        }
        directory_custody(&self.dir)
    }
}

pub fn directory_custody(dir: &Path) -> Result<(), &'static str> {
    let meta = fs::symlink_metadata(dir).map_err(|_| "state_dir_unreadable")?;
    if !meta.file_type().is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err("state_dir_custody");
    }
    Ok(())
}

/// This marker belongs to the signed root provider's App Group container,
/// not the user's profile tree. The helper cannot write it: Hold must travel
/// through the code-signing-pinned XPC connection and be durably acknowledged.
fn provider_marker_path() -> Result<PathBuf, &'static str> {
    let (container, uid) = crate::app_group::signed_provider_container()
        .map_err(|_| "gateway_marker_container_unresolved")?;
    if uid != 0 {
        return Err("gateway_marker_custody");
    }
    directory_custody(&container)?;
    Ok(container.join(PROVIDER_MARKER_FILE))
}

pub fn provider_boot_enabled() -> bool {
    let journal = NativeSystem::new().read(Stored::Journal);
    let marker = provider_marker_path().and_then(|path| read_root_file(&path));
    crate::gateway_gate::boot_enabled(journal, marker)
}

pub fn persist_provider_enabled(enabled: bool) -> Result<(), &'static str> {
    let path = provider_marker_path()?;
    persist_marker(&path, enabled)
}

fn persist_marker(path: &Path, enabled: bool) -> Result<(), &'static str> {
    if enabled {
        if read_root_file(path)?.as_deref() != Some(PROVIDER_MARKER) {
            write_atomically(path, PROVIDER_MARKER)?;
        }
    } else {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err("state_file_remove_failed"),
        }
    }
    // Also sync an apparently unchanged record: a previous attempt may have
    // renamed/unlinked it and then failed its directory fsync. Mere presence
    // (or absence) is not a durable acknowledgement on that retry.
    File::open(path.parent().ok_or("state_file_path")?)
        .and_then(|d| d.sync_all())
        .map_err(|_| "state_file_write_failed")
}

/// Read `path` if present: a regular root-owned file, not group or world
/// writable, one link, at most 64 KiB, unchanged during the read.
pub fn read_root_file(path: &Path) -> Result<Option<Vec<u8>>, &'static str> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("state_file_unreadable"),
    };
    let before = file.metadata().map_err(|_| "state_file_unreadable")?;
    if !before.is_file()
        || before.uid() != 0
        || before.mode() & 0o022 != 0
        || before.nlink() != 1
        || before.len() > MAX_FILE_BYTES
    {
        return Err("state_file_custody");
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "state_file_unreadable")?;
    let after = file.metadata().map_err(|_| "state_file_unreadable")?;
    if bytes.len() as u64 > MAX_FILE_BYTES
        || before.ino() != after.ino()
        || before.len() != after.len()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.mtime() != after.mtime()
    {
        return Err("state_file_changed");
    }
    Ok(Some(bytes))
}

/// Replace `path` atomically with `bytes` (0644).
pub fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    let dir = path.parent().ok_or("state_file_path")?;
    let temporary = path.with_extension("tmp");
    let _ = fs::remove_file(&temporary);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)
        .map_err(|_| "state_file_write_failed")?;
    // The creation mode is masked by the process umask; set it explicitly so
    // the state file has the same mode under any umask.
    file.set_permissions(fs::Permissions::from_mode(0o644))
        .map_err(|_| "state_file_write_failed")?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| "state_file_write_failed")?;
    drop(file);
    fs::rename(&temporary, path).map_err(|_| "state_file_write_failed")?;
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| "state_file_write_failed")
}

fn sysctl_text(name: &CStr) -> Result<String, &'static str> {
    let mut buffer = [0u8; 256];
    let mut length = buffer.len();
    let status = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buffer.as_mut_ptr().cast(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    if status != 0 {
        return Err("sysctl_read_failed");
    }
    let text = CStr::from_bytes_until_nul(&buffer[..length.min(buffer.len())])
        .map_err(|_| "sysctl_read_failed")?;
    Ok(text.to_string_lossy().into_owned())
}

fn sysctl_int(name: &CStr) -> Result<i32, &'static str> {
    let mut value: libc::c_int = 0;
    let mut length = std::mem::size_of::<libc::c_int>();
    let status = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&mut value as *mut libc::c_int).cast(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    if status != 0 || length != std::mem::size_of::<libc::c_int>() {
        return Err("sysctl_read_failed");
    }
    Ok(value)
}

fn sysctl_set_int(name: &CStr, value: i32) -> Result<(), &'static str> {
    let mut value: libc::c_int = value;
    let status = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            (&mut value as *mut libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>(),
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err("sysctl_write_failed")
    }
}

const FORWARDING_V4: &CStr = c"net.inet.ip.forwarding";
const FORWARDING_V6: &CStr = c"net.inet6.ip6.forwarding";

/// Read one bounded stream on its own thread.
fn drain(mut stream: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if out.len() < MAX_PFCTL_OUTPUT {
                        let room = MAX_PFCTL_OUTPUT - out.len();
                        out.extend_from_slice(&chunk[..n.min(room)]);
                    }
                }
            }
        }
        out
    })
}

/// Run `argv` (whose first element must be `/sbin/pfctl`) with `stdin`.
pub fn run_pfctl(argv: &[String], stdin: Option<&[u8]>) -> Result<PfOutput, &'static str> {
    if argv.first().map(String::as_str) != Some(crate::gateway_pf::PFCTL) {
        return Err("pfctl_argv_refused");
    }
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .env_clear()
        .current_dir("/")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "pfctl_spawn_failed")?;
    let out = drain(child.stdout.take().ok_or("pfctl_spawn_failed")?);
    let err = drain(child.stderr.take().ok_or("pfctl_spawn_failed")?);
    if let (Some(bytes), Some(mut input)) = (stdin, child.stdin.take()) {
        let _ = input.write_all(bytes);
    }
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < PFCTL_TIMEOUT => {
                std::thread::sleep(Duration::from_millis(5))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("pfctl_timeout");
            }
        }
    };
    let stdout = out.join().unwrap_or_default();
    let stderr = err.join().unwrap_or_default();
    Ok(PfOutput {
        status: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

/// The interface of the IPv4 default route (one `RTM_GET`), by index.
pub fn primary_interface() -> Result<Option<String>, &'static str> {
    #[repr(C)]
    struct Request {
        header: libc::rt_msghdr,
        destination: libc::sockaddr_in,
        netmask: libc::sockaddr_in,
    }
    let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if fd < 0 {
        return Err("route_socket_failed");
    }
    let pid = unsafe { libc::getpid() };
    let mut request: Request = unsafe { std::mem::zeroed() };
    request.header.rtm_msglen = std::mem::size_of::<Request>() as u16;
    request.header.rtm_version = libc::RTM_VERSION as u8;
    request.header.rtm_type = libc::RTM_GET as u8;
    request.header.rtm_addrs = libc::RTA_DST | libc::RTA_NETMASK;
    request.header.rtm_flags = libc::RTF_UP | libc::RTF_GATEWAY;
    request.header.rtm_pid = pid;
    request.header.rtm_seq = 1;
    for address in [&mut request.destination, &mut request.netmask] {
        address.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        address.sin_family = libc::AF_INET as u8;
    }
    let written = unsafe {
        libc::write(
            fd,
            (&request as *const Request).cast(),
            std::mem::size_of::<Request>(),
        )
    };
    if written < 0 {
        unsafe { libc::close(fd) };
        let errno = io::Error::last_os_error().raw_os_error();
        // No default route at all.
        return if errno == Some(libc::ESRCH) {
            Ok(None)
        } else {
            Err("route_get_failed")
        };
    }
    let mut buffer = [0u8; 2048];
    let result = loop {
        let read = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
        if read < std::mem::size_of::<libc::rt_msghdr>() as isize {
            break Err("route_get_failed");
        }
        let header: libc::rt_msghdr = unsafe { std::ptr::read_unaligned(buffer.as_ptr().cast()) };
        if header.rtm_pid == pid && header.rtm_seq == 1 {
            let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
            let named =
                unsafe { libc::if_indextoname(u32::from(header.rtm_index), name.as_mut_ptr()) };
            break if named.is_null() {
                Ok(None)
            } else {
                Ok(Some(
                    unsafe { CStr::from_ptr(name.as_ptr()) }
                        .to_string_lossy()
                        .into_owned(),
                ))
            };
        }
    };
    unsafe { libc::close(fd) };
    result
}

impl System for NativeSystem {
    fn kernel_build(&self) -> Result<String, &'static str> {
        sysctl_text(c"kern.osversion")
    }
    fn forwarding(&self) -> Result<Forwarding, &'static str> {
        let bit = |v: i32| u8::from(v != 0);
        Ok(Forwarding {
            v4: bit(sysctl_int(FORWARDING_V4)?),
            v6: bit(sysctl_int(FORWARDING_V6)?),
        })
    }
    fn set_forwarding(&mut self, value: Forwarding) -> Result<(), &'static str> {
        // IPv6 first when holding (it is never carried), IPv4 first when
        // restoring: never more forwarding than either end state.
        if value == Forwarding::OFF {
            sysctl_set_int(FORWARDING_V6, 0)?;
            sysctl_set_int(FORWARDING_V4, 0)
        } else {
            sysctl_set_int(FORWARDING_V4, i32::from(value.v4))?;
            sysctl_set_int(FORWARDING_V6, i32::from(value.v6))
        }
    }
    fn pfctl(&mut self, argv: &[String], stdin: Option<&[u8]>) -> Result<PfOutput, &'static str> {
        run_pfctl(argv, stdin)
    }
    fn interface(&self, name: &str) -> Result<Option<InterfaceView>, &'static str> {
        let all = crate::gateway_ifaddrs::interfaces().map_err(|_| "interfaces_unreadable")?;
        Ok(all
            .into_iter()
            .find(|i| i.name == name)
            .map(|i| InterfaceView {
                up: i.up(),
                index: i.index,
                ipv4: i.ipv4,
                name: i.name,
                // Bridge members are not read yet: MAC and port scope need the
                // G3 physical-member allowance (P1-7), so a schema-2 scope is
                // refused at admission (`port_not_a_bridge_member`).
                members: Vec::new(),
            }))
    }
    fn tunnel(&self, name: &str) -> Result<Option<TunnelView>, &'static str> {
        let all = crate::gateway_ifaddrs::interfaces().map_err(|_| "interfaces_unreadable")?;
        Ok(all
            .into_iter()
            .find(|i| i.name == name)
            .map(|i| TunnelView {
                index: i.index,
                mtu: u16::try_from(i.mtu).unwrap_or(0),
                up: i.up(),
                point_to_point: i.point_to_point(),
                ipv4: i.ipv4.iter().map(|(address, _)| *address).collect(),
            }))
    }
    fn primary_interface(&self) -> Result<Option<String>, &'static str> {
        primary_interface()
    }
    /// Unreadable interfaces count as no sharing: opt-out then restores the
    /// recorded baseline, never more forwarding than that.
    fn sharing_active(&self) -> bool {
        crate::gateway_ifaddrs::interfaces()
            .map(|all| all.iter().any(|i| sharing_bridge(&i.name) && i.up()))
            .unwrap_or(false)
    }
    fn heartbeat(
        &mut self,
        request: &HeartbeatRequest,
        scope: &[u8],
    ) -> Result<HeartbeatReport, &'static str> {
        crate::provider_xpc::query_provider_gateway(request, scope)
    }
    fn confirm_off(&mut self) -> Result<(), &'static str> {
        let report = crate::provider_xpc::query_provider_gateway(&HeartbeatRequest::off(), &[])?;
        if report.gate_open || report.reason != "gateway_off" {
            return Err("gateway_off_not_confirmed");
        }
        Ok(())
    }
    fn hold_provider(&mut self) {
        let _ = crate::provider_xpc::query_provider_gateway(&HeartbeatRequest::hold(), &[]);
    }
    fn read(&self, file: Stored) -> Result<Option<Vec<u8>>, &'static str> {
        match fs::symlink_metadata(&self.dir) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("state_dir_unreadable"),
            Ok(_) => {}
        }
        directory_custody(&self.dir)?;
        read_root_file(&self.path(file))
    }
    fn write(&mut self, file: Stored, bytes: &[u8]) -> Result<(), &'static str> {
        self.directory()?;
        write_atomically(&self.path(file), bytes)
    }
    fn remove(&mut self, file: Stored) -> Result<(), &'static str> {
        match fs::remove_file(self.path(file)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err("state_file_remove_failed"),
        }
    }
    fn now_ms(&self) -> u64 {
        let mut value: libc::timespec = unsafe { std::mem::zeroed() };
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut value) };
        (value.tv_sec as u64).saturating_mul(1000) + (value.tv_nsec as u64) / 1_000_000
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_followup_boot_journal_has_read_only_sandbox_access() {
        let entitlements = include_str!("../packaging/entitlements/provider.entitlements");
        assert!(entitlements.contains(
            "<key>com.apple.security.temporary-exception.files.absolute-path.read-only</key>"
        ));
        assert!(entitlements.contains("<string>/Library/Application Support/AEGIS/</string>"));
        assert!(!entitlements.contains("absolute-path.read-write"));
    }

    #[test]
    fn gateway_followup_marker_survives_restart_and_clears_on_off() {
        let dir = std::env::temp_dir().join(format!("aegis-gw-marker-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join(PROVIDER_MARKER_FILE);
        persist_marker(&path, true).unwrap();
        let restored = fs::read(&path).unwrap();
        assert_eq!(restored, PROVIDER_MARKER);
        assert!(crate::gateway_gate::boot_enabled(
            Ok(None),
            Ok(Some(restored))
        ));
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(persist_marker(&path, true), Err("state_file_custody"));
        } else {
            persist_marker(&path, true).unwrap();
        }
        persist_marker(&path, false).unwrap();
        persist_marker(&path, false).unwrap();
        assert_eq!(read_root_file(&path), Ok(None));
        assert!(!crate::gateway_gate::boot_enabled(Ok(None), Ok(None)));
        fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn gateway_followup_unreadable_state_directory_is_not_off() {
        let path = std::env::temp_dir().join(format!("aegis-gw-not-dir-{}", std::process::id()));
        fs::write(&path, b"not a directory").unwrap();
        let system = NativeSystem {
            dir: path.join("child"),
        };
        assert_eq!(system.read(Stored::Journal), Err("state_dir_unreadable"));
        assert!(crate::gateway_gate::boot_enabled(
            system.read(Stored::Journal),
            Ok(None)
        ));
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn gateway_sys_reads_kernel_build_and_forwarding_without_root() {
        let system = NativeSystem::new();
        let build = system.kernel_build().unwrap();
        assert!(!build.is_empty() && build.len() < 32, "{build}");
        let forwarding = system.forwarding().unwrap();
        assert!(forwarding.v4 <= 1 && forwarding.v6 <= 1);
        assert!(system.now_ms() > 0);
    }

    #[test]
    fn gateway_sys_refuses_any_program_but_pfctl() {
        assert_eq!(
            run_pfctl(&["/bin/sh".into(), "-c".into(), "true".into()], None),
            Err("pfctl_argv_refused")
        );
        // Parse-only, no root: pfctl reads the rules and loads nothing.
        let output = run_pfctl(
            &[
                "/sbin/pfctl".into(),
                "-o".into(),
                "none".into(),
                "-n".into(),
                "-v".into(),
                "-f".into(),
                "-".into(),
            ],
            Some(b"block drop in quick on bridge100 inet6 all\n"),
        )
        .unwrap();
        assert_eq!(output.status, 0, "{output:?}");
        assert!(output
            .stdout
            .contains("block drop in quick on bridge100 inet6 all"));
    }

    #[test]
    fn gateway_sys_primary_interface_resolves_or_is_absent() {
        // Whatever the host's default route, the lookup answers by name.
        if let Some(name) = primary_interface().unwrap() {
            assert!(!name.is_empty() && name.len() < 16, "{name}");
        }
    }

    #[test]
    fn gateway_sys_file_custody_refuses_non_root_files() {
        let dir = std::env::temp_dir().join(format!("aegis-gw-sys-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let path = dir.join("x.json");
        write_atomically(&path, b"{}").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"{}");
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o644);
        // Owned by the (non-root) test user: refused.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(read_root_file(&path), Err("state_file_custody"));
            assert_eq!(directory_custody(&dir), Err("state_dir_custody"));
        }
        assert_eq!(read_root_file(&dir.join("absent")), Ok(None));
        std::os::unix::fs::symlink(&path, dir.join("link")).unwrap();
        assert_eq!(
            read_root_file(&dir.join("link")),
            Err("state_file_unreadable")
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
