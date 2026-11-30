//! One establishment decision for every carrier in the signed pool, and the
//! on-disk carrier memory.
//!
//! [`classify_carrier_failure`] is the decision: a typed block signal
//! ([`DialFailure`], [`OuterHandshakeInterrupted`], [`CarrierUnavailable`])
//! may try the next carrier; anything else, including a certificate, ECH or
//! identity refusal, stops. The Linux client's relay loop applies it through
//! `retryable_pre_auth_failure`. [`open_pool`] is the same walk for a
//! platform opener (not yet used by the macOS extension, which keeps its own
//! equivalent classifier). There is no native-egress outcome here.
//!
//! [`load_memory`] and [`store_memory`] read and replace one profile's memory
//! file in a directory the caller supplies.

use aegis_core::brain::carrier_failover::{CarrierEstablishDecision, CarrierSignal};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

static INSTALLED_MEMORY_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Directory for the Linux client's on-disk carrier memory (otherwise the
/// install state directory when it exists). It is read only by the client's
/// relay module; another process, such as the macOS extension, passes its own
/// directory to [`load_memory`] and [`store_memory`]. A second call is refused.
pub fn install_carrier_memory_directory(path: &Path) -> bool {
    std::fs::create_dir_all(path).is_ok() && INSTALLED_MEMORY_DIR.set(path.to_path_buf()).is_ok()
}

pub fn installed_memory_directory() -> Option<PathBuf> {
    INSTALLED_MEMORY_DIR.get().cloned()
}

/// Most carrier memory files kept in one directory (one file per profile).
pub const MAX_MEMORY_FILES: usize = 32;

/// The memory file was refused: unreadable, not a regular file, a link,
/// oversized, or not a file this pool accepts. It carries no path or content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("carrier memory refused")]
pub struct MemoryRefused;

/// `<dir>/<64 lowercase hex of the profile identity>.json`. Only names of this
/// exact form are read, replaced or trimmed; other files in a caller-supplied
/// directory are never touched.
pub fn memory_file(dir: &Path, identity: &[u8; 32]) -> PathBuf {
    dir.join(format!("{}.json", hex::encode(identity)))
}

fn is_memory_file_name(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    name.strip_suffix(".json").is_some_and(|stem| {
        stem.len() == 64
            && stem
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// Load the profile's memory into `controller`. `Ok(false)`: no file. A file
/// that is a link, a FIFO or other non-regular file, larger than
/// [`MAX_MEMORY_BYTES`](aegis_core::brain::carrier_failover::MAX_MEMORY_BYTES)
/// or refused by the import is removed and the controller keeps its state.
pub fn load_memory(
    dir: &Path,
    identity: &[u8; 32],
    controller: &mut aegis_core::brain::carrier_failover::CarrierFailover,
    now: std::time::Instant,
) -> Result<bool, MemoryRefused> {
    use aegis_core::brain::carrier_failover::MAX_MEMORY_BYTES;
    use std::io::Read;
    let path = memory_file(dir, identity);
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // No link is followed, and opening a FIFO does not wait for a writer.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if !meta.file_type().is_file() => return Err(reset(&path)),
        _ => {}
    }
    let file = match options.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(reset(&path)),
    };
    match file.metadata() {
        Ok(meta) if meta.file_type().is_file() => {}
        _ => return Err(reset(&path)),
    }
    let mut bytes = Vec::new();
    let limit = u64::try_from(MAX_MEMORY_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    if file.take(limit).read_to_end(&mut bytes).is_err() || bytes.len() > MAX_MEMORY_BYTES {
        return Err(reset(&path));
    }
    controller
        .import_memory(&bytes, now)
        .map_err(|_| reset(&path))?;
    Ok(true)
}

fn reset(path: &Path) -> MemoryRefused {
    let _ = std::fs::remove_file(path);
    MemoryRefused
}

/// Replace the profile's memory file with `controller`'s memory. A new 0600
/// file with a random name is created exclusively (no link is followed),
/// written whole and renamed over the memory file, so a reader sees the old
/// file or the new one. At most [`MAX_MEMORY_FILES`] memory files are kept;
/// the oldest go first.
pub fn store_memory(
    dir: &Path,
    identity: &[u8; 32],
    controller: &aegis_core::brain::carrier_failover::CarrierFailover,
    now: std::time::Instant,
) -> Result<(), MemoryRefused> {
    use std::io::Write;
    let bytes = controller.export_memory(now).map_err(|_| MemoryRefused)?;
    let path = memory_file(dir, identity);
    trim_memory_files(dir, &path);
    let temporary = dir.join(format!(
        ".{}.{:016x}.tmp",
        hex::encode(identity),
        rand::random::<u64>()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let written = options.open(&temporary).and_then(|mut file| {
        file.write_all(&bytes)?;
        drop(file);
        std::fs::rename(&temporary, &path)
    });
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
        return Err(MemoryRefused);
    }
    Ok(())
}

fn trim_memory_files(dir: &Path, keep: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path == keep || !is_memory_file_name(&entry.file_name()) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            continue;
        }
        files.push((meta.modified().ok(), path));
    }
    if files.len() < MAX_MEMORY_FILES {
        return;
    }
    files.sort_by_key(|(modified, _)| *modified);
    let excess = files.len() + 1 - MAX_MEMORY_FILES;
    for (_, path) in files.into_iter().take(excess) {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(unix)]
const NETWORK_SALT_NAME: &str = "network-salt";
#[cfg(unix)]
const NETWORK_SALT_LEN: usize = 40;
/// A stored salt older than this is replaced and the memory records are removed.
pub const NETWORK_SALT_ROTATION: Duration = Duration::from_secs(30 * 24 * 60 * 60);

#[cfg(unix)]
enum SaltRead {
    Missing,
    Stale,
    Refused,
}

/// The 32-byte network salt in `dir/network-salt`, or a refusal.
///
/// The file is mode 0600. A missing file is created with `O_NOFOLLOW`,
/// `create_new` and `rename`. A file older than [`NETWORK_SALT_ROTATION`], or
/// dated ahead of the clock, is replaced and every memory record in the
/// directory is removed. A symlink, extra link, other owner, wrong mode or
/// wrong length refuses the memory; the caller still opens the session. Only
/// Unix stores a salt: elsewhere the memory is always refused.
pub fn network_salt(dir: &Path, now: SystemTime) -> Result<[u8; 32], MemoryRefused> {
    #[cfg(not(unix))]
    {
        let _ = (dir, now);
        Err(MemoryRefused)
    }
    #[cfg(unix)]
    {
        let path = dir.join(NETWORK_SALT_NAME);
        match read_network_salt(&path, now) {
            Ok(salt) => Ok(salt),
            Err(SaltRead::Missing) => write_network_salt(&path, now),
            Err(SaltRead::Stale) => {
                wipe_memory_records(dir);
                write_network_salt(&path, now)
            }
            Err(SaltRead::Refused) => Err(MemoryRefused),
        }
    }
}

#[cfg(unix)]
fn unix_secs(now: SystemTime) -> Result<u64, SaltRead> {
    let secs = now
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| SaltRead::Refused)?
        .as_secs();
    if secs == 0 {
        return Err(SaltRead::Refused);
    }
    Ok(secs)
}

#[cfg(unix)]
fn read_stored_salt(path: &Path) -> Result<([u8; 32], u64), SaltRead> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(SaltRead::Missing)
        }
        Err(_) => return Err(SaltRead::Refused),
    };
    let meta = file.metadata().map_err(|_| SaltRead::Refused)?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let owner = unsafe { libc::geteuid() };
    if !meta.file_type().is_file()
        || meta.nlink() != 1
        || meta.uid() != owner
        || meta.permissions().mode() & 0o777 != 0o600
        || meta.len() != NETWORK_SALT_LEN as u64
    {
        return Err(SaltRead::Refused);
    }
    let mut bytes = [0u8; NETWORK_SALT_LEN];
    file.take(NETWORK_SALT_LEN as u64)
        .read_exact(&mut bytes)
        .map_err(|_| SaltRead::Refused)?;
    let created = u64::from_be_bytes(bytes[..8].try_into().unwrap());
    if created == 0 {
        return Err(SaltRead::Refused);
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&bytes[8..]);
    Ok((salt, created))
}

/// The salt currently stored in `dir`, without creating or replacing it.
///
/// A caller that publishes memory compares this value with the salt it opened
/// on. [`network_salt`] is the wrong call for that comparison: a stale or
/// future-dated file would be rotated as a side effect of the read.
pub fn stored_network_salt(dir: &Path) -> Result<[u8; 32], MemoryRefused> {
    #[cfg(not(unix))]
    {
        let _ = dir;
        Err(MemoryRefused)
    }
    #[cfg(unix)]
    {
        read_stored_salt(&dir.join(NETWORK_SALT_NAME))
            .map(|(salt, _)| salt)
            .map_err(|_| MemoryRefused)
    }
}

#[cfg(unix)]
fn read_network_salt(path: &Path, now: SystemTime) -> Result<[u8; 32], SaltRead> {
    let (salt, created) = read_stored_salt(path)?;
    let now_secs = unix_secs(now)?;
    // A salt dated ahead of the clock was written by a clock that has since
    // been corrected. Rotating it fails toward less memory.
    if created > now_secs.saturating_add(60)
        || now_secs.saturating_sub(created) >= NETWORK_SALT_ROTATION.as_secs()
    {
        return Err(SaltRead::Stale);
    }
    Ok(salt)
}

#[cfg(unix)]
fn write_network_salt(path: &Path, now: SystemTime) -> Result<[u8; 32], MemoryRefused> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let created = unix_secs(now).map_err(|_| MemoryRefused)?;
    let salt: [u8; 32] = rand::random();
    let mut bytes = [0u8; NETWORK_SALT_LEN];
    bytes[..8].copy_from_slice(&created.to_be_bytes());
    bytes[8..].copy_from_slice(&salt);
    let temporary =
        path.with_file_name(format!(".network-salt.{:016x}.tmp", rand::random::<u64>()));
    let mut options = std::fs::OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    let written = options.open(&temporary).and_then(|mut file| {
        file.write_all(&bytes)?;
        drop(file);
        std::fs::rename(&temporary, path)
    });
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
        return Err(MemoryRefused);
    }
    Ok(salt)
}

#[cfg(unix)]
fn wipe_memory_records(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if is_memory_file_name(&entry.file_name()) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

pub use aegis_core::brain::carrier_failover::CarrierEstablishDecision as Decision;

/// The dial failed before any carrier bytes were authenticated.
#[derive(Debug, thiserror::Error)]
#[error("secure relay {protocol} dial failed: {io}")]
pub struct DialFailure {
    protocol: &'static str,
    #[source]
    io: std::io::Error,
}

impl DialFailure {
    /// A TCP dial.
    pub fn new(io: std::io::Error) -> Self {
        Self {
            protocol: "TCP",
            io,
        }
    }

    /// An enrolled QUIC dial. A handshake the peer never answered is a
    /// timeout; anything else keeps the error Quinn reported.
    pub fn quic(error: quinn::ConnectionError) -> Self {
        let kind = match &error {
            quinn::ConnectionError::TimedOut => std::io::ErrorKind::TimedOut,
            _ => std::io::ErrorKind::Other,
        };
        Self {
            protocol: "QUIC",
            io: std::io::Error::new(kind, error),
        }
    }

    pub fn io(&self) -> &std::io::Error {
        &self.io
    }
}

/// The outer carrier answered, or failed, before device authentication.
#[derive(Debug, thiserror::Error)]
#[error("secure carrier unavailable before device authentication: {0}")]
pub struct CarrierUnavailable(#[source] anyhow::Error);

impl CarrierUnavailable {
    pub fn new(error: anyhow::Error) -> Self {
        Self(error)
    }

    pub fn error(&self) -> &anyhow::Error {
        &self.0
    }
}

/// Outer TLS was cut at the transport layer. Certificate, alert and ECH
/// refusals are not this error and stay a stop.
#[derive(Debug, thiserror::Error)]
#[error("secure carrier outer TLS handshake interrupted before device authentication: {0}")]
pub struct OuterHandshakeInterrupted(#[source] std::io::Error);

impl OuterHandshakeInterrupted {
    pub fn new(error: std::io::Error) -> Self {
        Self(error)
    }
}

pub fn dial_failure(error: std::io::Error) -> anyhow::Error {
    DialFailure::new(error).into()
}

/// Classify one failed open. A block signal may advance the pool. Certificate,
/// ECH and identity failures are not these errors, so they stop the session
/// even when the message also says "reset" or "timeout".
pub fn classify_carrier_failure(error: &anyhow::Error) -> CarrierEstablishDecision {
    match switched_signal(error) {
        Some(signal) => CarrierEstablishDecision::Switch(signal),
        None => CarrierEstablishDecision::Stop,
    }
}

pub trait CarrierOpener {
    type Opened;
    fn open(
        &mut self,
        index: usize,
    ) -> impl Future<Output = Result<Self::Opened, anyhow::Error>> + Send;
}

#[derive(Debug)]
pub enum PoolOutcome<T> {
    Opened {
        index: usize,
        session: T,
    },
    /// The opener stopped on this carrier. Later carriers were not tried.
    Stopped {
        index: usize,
    },
    /// Every carrier in `order` returned a block signal.
    Exhausted,
}

/// Try `order` until one open succeeds. A stop ends the walk.
pub async fn open_pool<O: CarrierOpener>(
    order: &[usize],
    opener: &mut O,
) -> PoolOutcome<O::Opened> {
    for &index in order {
        match opener.open(index).await {
            Ok(session) => return PoolOutcome::Opened { index, session },
            Err(error) => match classify_carrier_failure(&error) {
                CarrierEstablishDecision::Switch(_) => continue,
                CarrierEstablishDecision::Stop | CarrierEstablishDecision::Opened => {
                    return PoolOutcome::Stopped { index };
                }
            },
        }
    }
    PoolOutcome::Exhausted
}

pub fn switched_signal(error: &anyhow::Error) -> Option<CarrierSignal> {
    for cause in error.chain() {
        if let Some(failure) = cause.downcast_ref::<DialFailure>() {
            return Some(if failure.io().kind() == std::io::ErrorKind::TimedOut {
                CarrierSignal::DialTimeout
            } else {
                CarrierSignal::DialRefused
            });
        }
        if cause.is::<OuterHandshakeInterrupted>() {
            return Some(CarrierSignal::HandshakeReset);
        }
        if let Some(unavailable) = cause.downcast_ref::<CarrierUnavailable>() {
            let inner = unavailable.error();
            if inner
                .chain()
                .any(|item| item.is::<tokio::time::error::Elapsed>())
            {
                return Some(CarrierSignal::EstablishmentTimeout);
            }
            if inner.chain().any(|item| {
                item.is::<OuterHandshakeInterrupted>()
                    || item.downcast_ref::<std::io::Error>().is_some_and(|io| {
                        matches!(
                            io.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::UnexpectedEof
                                | std::io::ErrorKind::BrokenPipe
                        )
                    })
            }) {
                return Some(CarrierSignal::HandshakeReset);
            }
            return Some(CarrierSignal::EdgeRefused);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::brain::carrier_failover::{
        CarrierFailover, CarrierFailoverSettings, CarrierOutcome, NetworkKey,
    };
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    fn policy() -> CarrierFailoverSettings {
        CarrierFailoverSettings {
            base_cooldown_ms: 1_000,
            max_cooldown_ms: 8_000,
            ..Default::default()
        }
    }

    struct Scripted {
        results: Vec<Result<&'static str, anyhow::Error>>,
    }

    impl CarrierOpener for Scripted {
        type Opened = &'static str;
        fn open(
            &mut self,
            _index: usize,
        ) -> impl Future<Output = Result<Self::Opened, anyhow::Error>> + Send {
            let next = self
                .results
                .pop()
                .unwrap_or_else(|| Err(anyhow::anyhow!("no scripted carrier")));
            async move { next }
        }
    }

    #[test]
    fn certificate_ech_and_identity_text_stops_even_if_it_mentions_a_block() {
        for message in [
            "certificate verify failed after reset",
            "ECH required but the server sent retry configs and then timed out",
            "device identity rejected the inner handshake",
        ] {
            let error = anyhow::anyhow!(message);
            assert_eq!(
                classify_carrier_failure(&error),
                CarrierEstablishDecision::Stop,
                "{message}"
            );
            assert!(switched_signal(&error).is_none());
        }
    }

    #[tokio::test]
    async fn stop_does_not_open_the_next_carrier() {
        let mut opener = Scripted {
            results: vec![
                Ok("second"),
                Err(anyhow::anyhow!("certificate verify failed")),
            ],
        };
        let outcome = open_pool(&[0, 1], &mut opener).await;
        assert!(matches!(outcome, PoolOutcome::Stopped { index: 0 }));
        assert_eq!(opener.results.len(), 1, "the next carrier stays unused");
    }

    struct TcpPair {
        blocked: std::net::SocketAddr,
        open: std::net::SocketAddr,
        released: bool,
    }

    impl CarrierOpener for TcpPair {
        type Opened = Vec<u8>;
        fn open(
            &mut self,
            index: usize,
        ) -> impl Future<Output = Result<Self::Opened, anyhow::Error>> + Send {
            let address = if index == 0 && !self.released {
                self.blocked
            } else {
                self.open
            };
            async move {
                let mut stream = TcpStream::connect(address).await.map_err(dial_failure)?;
                stream.write_all(b"ping").await?;
                let mut buf = [0; 4];
                stream.read_exact(&mut buf).await?;
                Ok(buf.to_vec())
            }
        }
    }

    struct UdpEcho {
        silent: std::net::SocketAddr,
        echo: std::net::SocketAddr,
    }

    impl CarrierOpener for UdpEcho {
        type Opened = Vec<u8>;
        fn open(
            &mut self,
            index: usize,
        ) -> impl Future<Output = Result<Self::Opened, anyhow::Error>> + Send {
            let target = if index == 0 { self.silent } else { self.echo };
            let expect_reply = index != 0;
            async move {
                let socket = UdpSocket::bind("127.0.0.1:0").await.map_err(dial_failure)?;
                socket
                    .send_to(b"ping", target)
                    .await
                    .map_err(dial_failure)?;
                let mut buf = [0; 4];
                let received =
                    tokio::time::timeout(Duration::from_millis(200), socket.recv_from(&mut buf))
                        .await;
                match received {
                    Ok(Ok((n, _))) if expect_reply => Ok(buf[..n].to_vec()),
                    _ => Err(dial_failure(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "udp carrier silent",
                    ))),
                }
            }
        }
    }

    #[tokio::test]
    async fn tcp_pool_switches_away_from_a_block_and_returns_after_cooldown() {
        let blocked = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blocked_addr = blocked.local_addr().unwrap();
        let open_addr = open.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                if let Ok((mut stream, _)) = open.accept().await {
                    let mut buf = [0; 4];
                    if stream.read_exact(&mut buf).await.is_ok() {
                        let _ = stream.write_all(b"pong").await;
                    }
                }
            }
        });
        drop(blocked);

        let mut opener = TcpPair {
            blocked: blocked_addr,
            open: open_addr,
            released: false,
        };
        let first = open_pool(&[0, 1], &mut opener).await;
        let PoolOutcome::Opened { index, session } = first else {
            panic!("blocked direct carrier did not yield to the open one");
        };
        assert_eq!(index, 1);
        assert_eq!(session, b"pong");

        let now = Instant::now();
        let mut brain = CarrierFailover::new(policy(), 2).unwrap();
        let network = NetworkKey::UNKNOWN;
        brain.record(
            network,
            0,
            CarrierOutcome::Failed(CarrierSignal::DialRefused),
            now,
        );
        let bytes = brain.export_memory(now).unwrap();
        let mut restored = CarrierFailover::new(policy(), 2).unwrap();
        restored.import_memory(&bytes, now).unwrap();
        assert_eq!(restored.plan(network, now).order, vec![1, 0]);

        let later = now + Duration::from_millis(1_000);
        let plan = restored.plan(network, later);
        assert_eq!(plan.trial, Some(0));
        opener.released = true;
        let returned = open_pool(&plan.order, &mut opener).await;
        assert!(matches!(returned, PoolOutcome::Opened { index: 0, .. }));
    }

    #[tokio::test]
    async fn udp_pool_carries_a_datagram_through_the_selected_carrier() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0; 4];
            if let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });
        let mut opener = UdpEcho {
            silent: silent_addr,
            echo: echo_addr,
        };
        let outcome = open_pool(&[0, 1], &mut opener).await;
        let PoolOutcome::Opened { index, session } = outcome else {
            panic!("udp carrier did not answer");
        };
        assert_eq!(index, 1);
        assert_eq!(session, b"ping");
        drop(silent);
    }

    #[cfg(unix)]
    #[test]
    fn persistent_salt_survives_reload_and_rotation_wipes_records() {
        use aegis_core::brain::carrier_failover::CarrierSignal;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::time::SystemTime;
        let dir = std::env::temp_dir().join(format!(
            "aegis-network-salt-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let now = SystemTime::now();
        let salt = network_salt(&dir, now).unwrap();
        let meta = std::fs::symlink_metadata(dir.join("network-salt")).unwrap();
        assert!(meta.file_type().is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(meta.nlink(), 1);
        assert_eq!(network_salt(&dir, now).unwrap(), salt);
        let key = NetworkKey::derive(&salt, &[b"eth0", &[192, 0, 2, 1], b"aa"]);
        let mut brain = CarrierFailover::new(
            CarrierFailoverSettings {
                persistent_network_salt: true,
                ..policy()
            },
            2,
        )
        .unwrap();
        let instant = Instant::now();
        brain.record(
            key,
            0,
            CarrierOutcome::Failed(CarrierSignal::DialRefused),
            instant,
        );
        let identity = [7u8; 32];
        store_memory(&dir, &identity, &brain, instant).unwrap();
        std::fs::write(dir.join("notes"), b"keep").unwrap();
        let mut restored = CarrierFailover::new(policy(), 2).unwrap();
        assert!(load_memory(&dir, &identity, &mut restored, instant).unwrap());
        assert_eq!(restored.plan(key, instant).order, vec![1, 0]);

        let stale = now - NETWORK_SALT_ROTATION - Duration::from_secs(1);
        let mut bytes = std::fs::read(dir.join("network-salt")).unwrap();
        let created = stale
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        bytes[..8].copy_from_slice(&created.to_be_bytes());
        std::fs::write(dir.join("network-salt"), &bytes).unwrap();
        std::fs::set_permissions(
            dir.join("network-salt"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let rotated = network_salt(&dir, now).unwrap();
        assert_ne!(rotated, salt);
        assert_eq!(std::fs::read(dir.join("notes")).unwrap(), b"keep");
        let mut wiped = CarrierFailover::new(policy(), 2).unwrap();
        assert!(!load_memory(&dir, &identity, &mut wiped, instant).unwrap());
        assert_eq!(wiped.plan(key, instant).order, vec![0, 1]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A salt dated in the future (a clock that was ahead when it was written
    /// and has since been corrected) is rotated like a stale one, instead of
    /// disabling the memory until someone deletes the file.
    #[cfg(unix)]
    #[test]
    fn future_dated_salt_is_rotated_not_refused_forever() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "aegis-network-salt-future-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let now = SystemTime::now();
        let ahead = now + Duration::from_secs(24 * 60 * 60);
        let salt = network_salt(&dir, ahead).unwrap();
        let record = memory_file(&dir, &[3u8; 32]);
        std::fs::write(&record, b"{}").unwrap();
        std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).unwrap();
        let rotated = network_salt(&dir, now).expect("a future-dated salt is replaced");
        assert_ne!(rotated, salt);
        assert!(!record.exists(), "rotation removes the memory records");
        assert_eq!(network_salt(&dir, now).unwrap(), rotated);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn substituted_or_corrupt_salt_refuses_memory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "aegis-network-salt-bad-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let outside = std::env::temp_dir().join(format!(
            "aegis-network-salt-victim-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&outside).unwrap();
        let victim = outside.join("salt");
        std::fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("network-salt")).unwrap();
        assert!(network_salt(&dir, std::time::SystemTime::now()).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        let _ = std::fs::remove_file(dir.join("network-salt"));
        std::fs::write(dir.join("network-salt"), b"short").unwrap();
        std::fs::set_permissions(
            dir.join("network-salt"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(network_salt(&dir, std::time::SystemTime::now()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }
}
