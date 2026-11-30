//! B-14 live Linux gateway lease. Only the confirmed runtime client can open
//! the helper's kernel-expiring nft admission; dropping this socket revokes it.
#![cfg(target_os = "linux")]

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

#[allow(dead_code)] // canonical root source remains a separate strict reader
const STATE: &str = "/var/lib/aegis-install/client/gateway-b14.json";
const SOCKET: &str = "/run/aegis-auto-gateway/authority.sock";
#[allow(dead_code)]
const SIGNED: &str = "/etc/aegis/gateway-capability.json";
const VIEW_STATE: &str = "/run/aegis-gateway-view/gateway-b14.json";
const VIEW_SIGNED: &str = "/run/aegis-gateway-view/gateway-capability.json";

#[allow(dead_code)]
fn root_json(path: &Path) -> Result<Value> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let before = file.metadata()?;
    if !before.is_file()
        || before.uid() != 0
        || before.nlink() != 1
        || before.mode() & 0o022 != 0
        || before.len() > 65536
    {
        bail!("gateway source file custody changed");
    }
    let mut bytes = Vec::new();
    file.by_ref().take(65537).read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if bytes.len() > 65536
        || before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.len() != after.len()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
    {
        bail!("gateway source file changed during held read");
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn gateway_view_json(path: &Path) -> Result<Value> {
    if path != Path::new(VIEW_STATE) && path != Path::new(VIEW_SIGNED) {
        bail!("gateway private view path is not fixed");
    }
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    if uid == 0 || gid == 0 {
        bail!("gateway data client cannot run as root");
    }
    let parent = fs::symlink_metadata("/run/aegis-gateway-view")?;
    if !parent.file_type().is_dir()
        || parent.uid() != uid
        || parent.gid() != gid
        || parent.mode() & 0o777 != 0o700
    {
        bail!("gateway private view directory changed");
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let before = file.metadata()?;
    if !before.is_file()
        || before.uid() != uid
        || before.gid() != gid
        || before.nlink() != 1
        || before.mode() & 0o777 != 0o600
        || before.len() > 65536
    {
        bail!("gateway private view custody changed");
    }
    let mut bytes = Vec::new();
    file.by_ref().take(65537).read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if bytes.len() > 65536
        || before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.len() != after.len()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
    {
        bail!("gateway private view changed during held read");
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn signed_scope(bundle: &Path, identity_dir: &Path) -> Result<()> {
    use aegis_client::device_bundle_profile::{load, profile_digest};
    use aegis_core::wide_product::WideProductMode;
    use sha2::{Digest, Sha256};
    let profile = load(bundle)?;
    if profile.mode()? != WideProductMode::GatewayLan {
        bail!("online device profile has no signed LAN gateway capability");
    }
    let digest = profile_digest(bundle)?;
    let sidecar = gateway_view_json(Path::new(VIEW_SIGNED))?;
    if sidecar.get("schema").and_then(Value::as_str) != Some("aegis_b14_signed_gateway_v1")
        || sidecar.get("bundle_dir").and_then(Value::as_str) != bundle.to_str()
        || sidecar.get("identity_dir").and_then(Value::as_str) != identity_dir.to_str()
        || sidecar.get("profile_sha256").and_then(Value::as_str) != Some(digest.as_str())
    {
        bail!("gateway runtime bundle differs from issuer-pinned ADMIN source");
    }
    let state = gateway_view_json(Path::new(VIEW_STATE))?;
    let scope = json!({
        "ip_families": state.get("ip_families").context("gateway family scope missing")?,
        "lan": state.get("lan").context("gateway LAN scope missing")?,
        "listen_port": state.get("listen_port").context("gateway listener missing")?,
    });
    let scope_sha256 = hex::encode(Sha256::digest(serde_json::to_vec(&scope)?));
    if profile
        .gateway_capability
        .as_ref()
        .map(|cap| cap.scope_sha256.as_str())
        != Some(scope_sha256.as_str())
    {
        bail!("gateway runtime LAN scope differs from signed capability");
    }
    Ok(())
}

pub(crate) fn prebind_requested(
    client_config: &Path,
    online_bundle: Option<&Path>,
    identity_dir: Option<&Path>,
) -> Result<bool> {
    let path = Path::new(VIEW_STATE);
    let metadata = match fs::symlink_metadata(path) {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    if uid == 0
        || !metadata.file_type().is_file()
        || metadata.uid() != uid
        || gid == 0
        || metadata.gid() != gid
        || metadata.nlink() != 1
        || metadata.mode() & 0o777 != 0o600
    {
        bail!("gateway prebind state custody changed");
    }
    let state = gateway_view_json(path)?;
    if !prebind_state_admits(&state, client_config) {
        bail!("gateway prebind source state or client configuration changed");
    }
    signed_scope(
        online_bundle.context("gateway prebind requires online enrolled bundle")?,
        identity_dir.context("gateway prebind requires live identity")?,
    )?;
    Ok(true)
}

/// Schema 1 is an interface scope; schema 2 is the same owner with bridge
/// port scopes (CIDR -> exact ingress port and optional source MAC).
fn prebind_state_admits(state: &Value, client_config: &Path) -> bool {
    matches!(state.get("schema").and_then(Value::as_u64), Some(1 | 2))
        && matches!(
            state.get("status").and_then(Value::as_str),
            Some("closed" | "active")
        )
        && state.get("client_config").and_then(Value::as_str) == client_config.to_str()
}

fn deadline_packet(deadline: tokio::time::Instant) -> Result<(String, u64)> {
    // Sample the kernel clock first. A later Tokio/standard Instant sample
    // only shortens the transmitted deadline; the inverse order extends it.
    let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut clock) } != 0
        || clock.tv_sec < 0
        || !(0..1_000_000_000).contains(&clock.tv_nsec)
    {
        bail!("gateway monotonic clock unavailable");
    }
    let now = u128::try_from(clock.tv_sec)? * 1_000_000_000 + u128::try_from(clock.tv_nsec)?;
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining < Duration::from_secs(1) || remaining > Duration::from_secs(24 * 60 * 60) {
        bail!("gateway ACK deadline is expired, too near, or unbounded");
    }
    let absolute = now
        .checked_add(remaining.as_nanos())
        .and_then(|value| u64::try_from(value).ok())
        .context("gateway ACK deadline overflow")?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let boot = boot.trim().to_owned();
    if boot.len() != 36
        || !boot
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
    {
        bail!("gateway boot identity invalid");
    }
    Ok((boot, absolute))
}

pub(crate) struct GatewayLease {
    socket: UnixStream,
    peer_pid: i32,
    peer_pidfd: OwnedFd,
}

async fn read_line(socket: &mut UnixStream) -> Result<Vec<u8>> {
    let mut line = Vec::with_capacity(128);
    loop {
        let mut byte = [0_u8];
        socket
            .read_exact(&mut byte)
            .await
            .context("gateway authority reply unavailable")?;
        if byte[0] == b'\n' {
            return Ok(line);
        }
        if line.len() >= 4096 {
            bail!("gateway authority reply too large");
        }
        line.push(byte[0]);
    }
}

fn pidfd_live(pidfd: &OwnedFd) -> Result<()> {
    let mut poll = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&raw mut poll, 1, 0) } != 0 || poll.revents != 0 {
        bail!("gateway authority process ended");
    }
    Ok(())
}

fn private_socket_custody() -> Result<(u64, u64)> {
    let parent = fs::symlink_metadata("/run/aegis-auto-gateway")?;
    let leaf = fs::symlink_metadata(SOCKET)?;
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    if !helper_socket_custody_admits(uid, gid, &parent, &leaf) {
        bail!("gateway authority socket path custody changed");
    }
    Ok((leaf.dev(), leaf.ino()))
}

/// A root helper's private socket: its directory is root:<data gid> 0710
/// (the authority's RuntimeDirectory) and the socket root:<data gid> 0660.
/// The helpers run with Group=aegis-gateway, so neither needs CAP_CHOWN; the
/// group holds only the data account, which must not be root.
pub(crate) fn helper_socket_custody_admits(
    uid: u32,
    gid: u32,
    parent: &fs::Metadata,
    leaf: &fs::Metadata,
) -> bool {
    helper_socket_modes_admit(
        uid,
        gid,
        (
            parent.file_type().is_dir(),
            parent.uid(),
            parent.gid(),
            parent.mode(),
        ),
        (
            leaf.file_type().is_socket(),
            leaf.uid(),
            leaf.gid(),
            leaf.mode(),
            leaf.nlink(),
        ),
    )
}

fn helper_socket_modes_admit(
    uid: u32,
    gid: u32,
    parent: (bool, u32, u32, u32),
    leaf: (bool, u32, u32, u32, u64),
) -> bool {
    uid != 0
        && gid != 0
        && parent.0
        && parent.1 == 0
        && parent.2 == gid
        && parent.3 & 0o777 == 0o710
        && leaf.0
        && leaf.1 == 0
        && leaf.2 == gid
        && leaf.3 & 0o777 == 0o660
        && leaf.4 == 1
}

fn verify_peer(socket: &UnixStream) -> Result<(i32, OwnedFd)> {
    let mut creds: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut creds).cast(),
            &raw mut len,
        )
    };
    if rc != 0
        || len as usize != std::mem::size_of::<libc::ucred>()
        || creds.uid != 0
        || creds.pid <= 1
    {
        bail!("gateway authority peer identity unavailable");
    }
    // The authority is PR_SET_DUMPABLE=0; never make the capless data client
    // read its `/proc/<pid>` fields or query PID1's privileged control bus.
    // The actor proves its own unit/source before exposing a private socket.
    let raw_pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, creds.pid, 0) };
    if raw_pidfd < 0 {
        bail!("gateway authority pidfd unavailable");
    }
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw_pidfd as i32) };
    pidfd_live(&pidfd)?;
    Ok((creds.pid, pidfd))
}

impl GatewayLease {
    /// Called only after Supervisor's current PolicyAck and required worker
    /// checks. An absent opt-in state leaves ordinary local mode untouched.
    pub(crate) async fn activate_if_configured<F>(
        client_config: &Path,
        online_bundle: Option<&Path>,
        identity_dir: Option<&Path>,
        checked_ack_deadline: F,
    ) -> Result<Option<Self>>
    where
        F: FnOnce() -> Result<Option<tokio::time::Instant>>,
    {
        let state = Path::new(VIEW_STATE);
        let metadata = match fs::symlink_metadata(state) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        if uid == 0
            || !metadata.file_type().is_file()
            || gid == 0
            || metadata.uid() != uid
            || metadata.gid() != gid
            || metadata.nlink() != 1
            || metadata.mode() & 0o777 != 0o600
        {
            bail!("gateway opt-in state has untrusted owner or mode");
        }
        let bundle =
            online_bundle.context("gateway requires a live online issuance and PolicyAck")?;
        let identity_dir = identity_dir.context("gateway live identity directory missing")?;
        signed_scope(bundle, identity_dir)?;
        let ack_deadline =
            checked_ack_deadline()?.context("gateway authenticated ACK deadline missing")?;
        let connected = tokio::time::timeout(Duration::from_secs(2), async {
            let socket_identity = private_socket_custody()?;
            let mut socket = UnixStream::connect(SOCKET)
                .await
                .context("gateway authority helper unavailable")?;
            if private_socket_custody()? != socket_identity {
                bail!("gateway authority socket replaced during connect");
            }
            let (peer_pid, peer_pidfd) = verify_peer(&socket)?;
            let challenge: Value = serde_json::from_slice(&read_line(&mut socket).await?)?;
            let nonce = challenge
                .get("challenge")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("gateway authority challenge missing"))?;
            if challenge.get("schema").and_then(Value::as_u64) != Some(1)
                || nonce.len() != 64
                || !nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                bail!("gateway authority challenge invalid");
            }
            let (boot_id, deadline_monotonic_ns) = deadline_packet(ack_deadline)?;
            let payload = json!({
                "schema": 1,
                "action": "activate",
                "challenge": nonce,
                "client_config": client_config.to_str().context("non-UTF8 client config path")?,
                "boot_id": boot_id,
                "deadline_monotonic_ns": deadline_monotonic_ns,
            });
            socket
                .write_all(serde_json::to_string(&payload)?.as_bytes())
                .await?;
            socket.write_all(b"\n").await?;
            if read_line(&mut socket).await? != b"ACTIVE" {
                bail!("gateway authority refused activation");
            }
            pidfd_live(&peer_pidfd)?;
            Ok(Self {
                socket,
                peer_pid,
                peer_pidfd,
            })
        })
        .await
        .context("gateway activation deadline elapsed")??;
        Ok(Some(connected))
    }

    pub(crate) async fn heartbeat(&mut self, ack_deadline: tokio::time::Instant) -> Result<()> {
        tokio::time::timeout(Duration::from_millis(750), async {
            pidfd_live(&self.peer_pidfd)?;
            let (pid, _pidfd) = verify_peer(&self.socket)?;
            if pid != self.peer_pid {
                bail!("gateway authority peer generation changed");
            }
            let (boot_id, deadline_monotonic_ns) = deadline_packet(ack_deadline)?;
            let payload = json!({
                "schema": 1,
                "action": "alive",
                "boot_id": boot_id,
                "deadline_monotonic_ns": deadline_monotonic_ns,
            });
            self.socket
                .write_all(serde_json::to_string(&payload)?.as_bytes())
                .await?;
            self.socket.write_all(b"\n").await?;
            if read_line(&mut self.socket).await? != b"ALIVE" {
                bail!("gateway authority lease expired");
            }
            Ok(())
        })
        .await
        .context("gateway heartbeat deadline elapsed")?
    }
}

impl Drop for GatewayLease {
    fn drop(&mut self) {
        unsafe {
            libc::shutdown(self.socket.as_raw_fd(), libc::SHUT_RDWR);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{deadline_packet, read_line};
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixStream;
    use tokio::time::{sleep, timeout, Duration, Instant};

    #[test]
    fn helper_socket_is_root_owned_and_group_shared_with_the_data_account() {
        let dir = (true, 0, 997, 0o710);
        assert!(super::helper_socket_modes_admit(
            997,
            997,
            dir,
            (true, 0, 997, 0o660, 1)
        ));
        for leaf in [
            (true, 997, 997, 0o600, 1), // pre-fix shape: chowned to the client
            (true, 0, 0, 0o660, 1),
            (true, 0, 997, 0o666, 1),
            (false, 0, 997, 0o660, 1),
            (true, 0, 997, 0o660, 2),
        ] {
            assert!(
                !super::helper_socket_modes_admit(997, 997, dir, leaf),
                "{leaf:?}"
            );
        }
        assert!(!super::helper_socket_modes_admit(
            997,
            997,
            (true, 0, 997, 0o750),
            (true, 0, 997, 0o660, 1)
        ));
        assert!(!super::helper_socket_modes_admit(
            0,
            0,
            (true, 0, 0, 0o710),
            (true, 0, 0, 0o660, 1)
        ));
    }

    #[test]
    fn prebind_admits_interface_and_bridge_port_scope_owners_only() {
        let config = std::path::Path::new("/run/aegis-gateway-view/client.toml");
        for (schema, status, admitted) in [
            (1, "closed", true),
            (2, "closed", true),
            (2, "active", true),
            (3, "closed", false),
            (2, "preparing_closed", false),
        ] {
            let state = serde_json::json!({"schema": schema, "status": status,
                "client_config": "/run/aegis-gateway-view/client.toml"});
            assert_eq!(
                super::prebind_state_admits(&state, config),
                admitted,
                "{schema} {status}"
            );
        }
        let other = serde_json::json!({"schema": 2, "status": "closed",
            "client_config": "/etc/aegis/other.toml"});
        assert!(!super::prebind_state_admits(&other, config));
    }
    #[test]
    fn stale_and_unbounded_ack_deadlines_never_mint_a_packet() {
        assert!(deadline_packet(Instant::now() - Duration::from_millis(1)).is_err());
        assert!(deadline_packet(Instant::now() + Duration::from_millis(750)).is_err());
        assert!(deadline_packet(Instant::now() + Duration::from_secs(25 * 60 * 60)).is_err());
    }

    #[test]
    fn current_ack_deadline_is_bound_to_the_live_kernel_clock() {
        fn monotonic_ns() -> u64 {
            let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut clock) },
                0
            );
            (clock.tv_sec as u64) * 1_000_000_000 + clock.tv_nsec as u64
        }
        let before = monotonic_ns();
        let (boot, absolute) = deadline_packet(Instant::now() + Duration::from_secs(5)).unwrap();
        let after = monotonic_ns();
        assert_eq!(
            boot,
            std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .unwrap()
                .trim()
        );
        assert!(absolute >= before + 3_000_000_000);
        assert!(absolute <= after + 6_000_000_000);
    }

    #[tokio::test]
    async fn slow_fragmented_helper_cannot_extend_total_reply_deadline() {
        let (mut client, mut helper) = UnixStream::pair().unwrap();
        let mut writer = tokio::spawn(async move {
            loop {
                if helper.write_all(b"x").await.is_err() {
                    return;
                }
                sleep(Duration::from_millis(40)).await;
            }
        });
        let start = Instant::now();
        assert!(timeout(Duration::from_millis(180), read_line(&mut client))
            .await
            .is_err());
        assert!(start.elapsed() < Duration::from_millis(400));
        drop(client);
        writer.abort();
        let _ = (&mut writer).await;
        assert!(writer.is_finished());
    }
}
