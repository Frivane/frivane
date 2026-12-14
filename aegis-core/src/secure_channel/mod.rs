//! Authenticated TLS 1.3 byte channel, independent of the outer CDN TLS.
//!
//! This module uses only explicit trust roots and never exports traffic keys.
//! Certificate provisioning and fleet-wide live revocation are separate concerns.

#[cfg(feature = "device-enrollment")]
mod ca_signature;
#[cfg(feature = "device-enrollment")]
pub mod ca_transition;
#[cfg(feature = "device-enrollment")]
pub mod cert_lifecycle;
#[cfg(feature = "device-enrollment")]
pub mod certificate_reload;
mod client_tls;
#[cfg(feature = "device-enrollment")]
pub mod enrollment;
#[cfg(feature = "device-enrollment")]
pub mod enrollment_tls;
#[cfg(feature = "device-enrollment")]
pub mod enrollment_wire;
pub mod grpc_io;
#[cfg(feature = "device-enrollment")]
pub mod kx_floor;
#[cfg(feature = "device-enrollment")]
pub mod kx_floor_delivery;
mod kx_floor_gate;
#[cfg(feature = "device-enrollment")]
pub mod kx_floor_local;
pub mod kx_floor_paths;
#[cfg(feature = "device-enrollment")]
pub mod leaf_renewal;
pub mod registry;
#[cfg(feature = "device-enrollment")]
mod server_group;
pub mod server_identity;
#[cfg(feature = "device-enrollment")]
pub use server_group::GroupConnection;
mod server_tls;
mod settings;
pub use registry::{AuthorizationLease, LiveAuthorization, RegistryWatcher};
pub use settings::{ClientSettings, ServerSettings};
pub mod datagram;
mod early_device_verifier;
pub mod poisson_control;
pub mod poisson_insertion;
pub mod policy_ack;
pub mod private_control;
#[cfg(feature = "quic-segment-gate")]
pub mod quic_datagram;
pub mod relay_shaping;

use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

pub const GRPC_PATH: &str = "/tunnel.v1.Channel/Connect";
const MAX_CREDENTIAL_BYTES: u64 = 1024 * 1024;
const MAX_OPEN_BYTES: usize = 1024;

/// Authentication outcomes that may be charged to an already established
/// end-client identity. I/O error kinds or error text alone are not auth proof.
#[derive(Debug, thiserror::Error)]
pub enum AuthenticationFailure {
    #[error("inner TLS authentication timed out")]
    Timeout,
    #[error("inner TLS device certificate missing")]
    MissingCertificate,
    #[error("inner TLS device is not allowed")]
    DeviceNotAllowed,
    #[error("inner TLS device certificate rejected")]
    CertificateRejected(#[source] io::Error),
}

impl AuthenticationFailure {
    pub fn from_io(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }
}

fn classify_certificate_failure(error: io::Error) -> io::Error {
    if matches!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::InvalidCertificate(
            rustls::CertificateError::ApplicationVerificationFailure
        ))
    ) {
        return io::Error::new(
            io::ErrorKind::PermissionDenied,
            AuthenticationFailure::DeviceNotAllowed,
        );
    }
    let rejected = matches!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::NoCertificatesPresented | rustls::Error::InvalidCertificate(_))
    );
    if rejected {
        io::Error::new(
            error.kind(),
            AuthenticationFailure::CertificateRejected(error),
        )
    } else {
        error
    }
}

/// Separate bounded budgets for device authentication and authorized channels.
/// A peer identity is the direct client or a verified forwarded client, never
/// an untrusted header. Missing identities share a bounded unknown bucket.
///
/// Established sessions are also counted per authenticated device: the
/// SHA-256 of its verified leaf certificate, independent of peer address.
/// Admission never displaces an established session. Instead the last
/// `reserved_sessions` global slots admit only a device that holds fewer than
/// `reserved_sessions_per_device` sessions, so other devices cannot take
/// every slot (see [`Self::session_quota`] for the defaults).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdmissionLimits {
    pub max_handshakes: usize,
    pub max_sessions: usize,
    pub max_handshakes_per_peer: usize,
    pub max_sessions_per_peer: usize,
    /// Sessions of one device across all peers. Unset: `max_sessions_per_peer`.
    pub max_sessions_per_device: Option<usize>,
    /// Global slots kept for devices below their floor. Unset: a quarter of
    /// `max_sessions`. Zero disables the reserve.
    pub reserved_sessions: Option<usize>,
    /// A device holding fewer sessions than this may use the reserve. Unset:
    /// 8, or the device quota if that is smaller.
    pub reserved_sessions_per_device: Option<usize>,
}

impl Default for AdmissionLimits {
    fn default() -> Self {
        Self {
            max_handshakes: 128,
            max_sessions: 1024,
            max_handshakes_per_peer: 16,
            max_sessions_per_peer: 128,
            max_sessions_per_device: None,
            reserved_sessions: None,
            reserved_sessions_per_device: None,
        }
    }
}

/// Default floor of sessions per device that may draw on the reserve.
const DEFAULT_RESERVED_SESSIONS_PER_DEVICE: usize = 8;

/// Effective established-session limits after defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionQuota {
    pub total: usize,
    pub per_peer: usize,
    pub per_device: usize,
    pub reserved: usize,
    pub reserved_per_device: usize,
}

impl AdmissionLimits {
    /// Resolve and validate the established-session limits. With the
    /// defaults (1024 total, 128 per peer) one device holds at most 128
    /// sessions, 256 slots are reserved and the floor is 8. A device below
    /// its floor is never refused for global capacity while at most
    /// `reserved / reserved_per_device - 1` other devices hold sessions (31
    /// with the defaults). Its peer bucket, its own quota and the
    /// pre-authentication handshake pool still apply.
    pub fn session_quota(&self) -> io::Result<SessionQuota> {
        let per_device = self
            .max_sessions_per_device
            .unwrap_or(self.max_sessions_per_peer);
        let reserved = self.reserved_sessions.unwrap_or(self.max_sessions / 4);
        let reserved_per_device = self
            .reserved_sessions_per_device
            .unwrap_or(DEFAULT_RESERVED_SESSIONS_PER_DEVICE.min(per_device));
        if !(1..=self.max_sessions).contains(&per_device)
            || reserved >= self.max_sessions
            || !(1..=per_device).contains(&reserved_per_device)
        {
            return Err(invalid("invalid inner TLS device session limits"));
        }
        Ok(SessionQuota {
            total: self.max_sessions,
            per_peer: self.max_sessions_per_peer,
            per_device,
            reserved,
            reserved_per_device,
        })
    }
}

/// Share of a pool of `total` for one address that stands for many clients,
/// such as the operator's own first hop: everything but a quarter, which is
/// left to the other peers, and never less than one peer's quota.
pub fn group_share(total: usize, per_peer: usize) -> usize {
    per_peer.max(total - total / 4)
}

/// The address that one client's quota is charged to: IPv4 as is, IPv6 by its
/// /64. One subscriber owns a whole /64, so charging single IPv6 addresses
/// would let that subscriber take every slot of the pool.
fn peer_network(peer: IpAddr) -> IpAddr {
    match peer.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) >> 64 << 64).into()),
        ip => ip,
    }
}

#[derive(Clone)]
struct AdmissionPool {
    permits: Arc<tokio::sync::Semaphore>,
    peers: Arc<std::sync::Mutex<HashMap<Option<IpAddr>, usize>>>,
    per_peer: usize,
    per_group: usize,
}

pub struct AdmissionPermit {
    _permit: tokio::sync::OwnedSemaphorePermit,
    peers: Arc<std::sync::Mutex<HashMap<Option<IpAddr>, usize>>>,
    peer: Option<IpAddr>,
}

impl AdmissionPool {
    fn new(total: usize, per_peer: usize) -> Self {
        Self {
            permits: Arc::new(tokio::sync::Semaphore::new(total)),
            peers: Arc::new(std::sync::Mutex::new(HashMap::new())),
            per_peer,
            per_group: group_share(total, per_peer),
        }
    }

    fn acquire(&self, peer: Option<IpAddr>, quota: usize) -> io::Result<AdmissionPermit> {
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| capacity())?;
        let mut peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        let count = peers.entry(peer).or_default();
        if *count >= quota {
            return Err(capacity());
        }
        *count += 1;
        Ok(AdmissionPermit {
            _permit: permit,
            peers: self.peers.clone(),
            peer,
        })
    }
}

impl Drop for AdmissionPermit {
    fn drop(&mut self) {
        let mut peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = peers.get_mut(&self.peer) {
            *count -= 1;
            if *count == 0 {
                peers.remove(&self.peer);
            }
        }
    }
}

fn capacity() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "secure channel capacity exhausted",
    )
}

fn device_quota() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "secure channel device session quota exhausted",
    )
}

/// Authenticated device identity: SHA-256 of its verified leaf certificate.
type DeviceKey = [u8; 32];

#[derive(Default)]
struct SessionLedger {
    total: usize,
    peers: HashMap<Option<IpAddr>, usize>,
    devices: HashMap<DeviceKey, usize>,
}

fn release_count<K: std::hash::Hash + Eq>(counts: &mut HashMap<K, usize>, key: &K) {
    if let Some(count) = counts.get_mut(key) {
        *count -= 1;
        if *count == 0 {
            counts.remove(key);
        }
    }
}

/// Global, per-peer and per-device established-session accounting under one
/// lock, so every bound is checked and charged atomically.
#[derive(Clone)]
struct SessionPool {
    ledger: Arc<std::sync::Mutex<SessionLedger>>,
    quota: SessionQuota,
}

/// One established-session slot. Dropping it returns the global, peer and
/// device counts together; nothing else releases or revokes it.
pub struct SessionPermit {
    ledger: Arc<std::sync::Mutex<SessionLedger>>,
    peer: Option<IpAddr>,
    device: DeviceKey,
}

impl SessionPool {
    fn new(quota: SessionQuota) -> Self {
        Self {
            ledger: Arc::new(std::sync::Mutex::new(SessionLedger::default())),
            quota,
        }
    }

    fn acquire(
        &self,
        peer: Option<IpAddr>,
        per_peer: usize,
        device: DeviceKey,
    ) -> io::Result<SessionPermit> {
        let quota = self.quota;
        let mut ledger = self.ledger.lock().unwrap_or_else(|e| e.into_inner());
        let device_held = ledger.devices.get(&device).copied().unwrap_or(0);
        if device_held >= quota.per_device {
            return Err(device_quota());
        }
        if ledger.peers.get(&peer).copied().unwrap_or(0) >= per_peer {
            return Err(capacity());
        }
        // A device below its floor may take any free slot. Every other
        // admission leaves the reserved slots for such devices.
        let open = if device_held < quota.reserved_per_device {
            quota.total
        } else {
            quota.total - quota.reserved
        };
        if ledger.total >= open {
            return Err(capacity());
        }
        ledger.total += 1;
        *ledger.peers.entry(peer).or_default() += 1;
        *ledger.devices.entry(device).or_default() += 1;
        Ok(SessionPermit {
            ledger: self.ledger.clone(),
            peer,
            device,
        })
    }

    fn held(&self) -> usize {
        self.ledger.lock().unwrap_or_else(|e| e.into_inner()).total
    }
}

impl Drop for SessionPermit {
    fn drop(&mut self) {
        let mut ledger = self.ledger.lock().unwrap_or_else(|e| e.into_inner());
        ledger.total -= 1;
        release_count(&mut ledger.peers, &self.peer);
        release_count(&mut ledger.devices, &self.device);
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub(crate) fn credential(path: &Path, private: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        crate::windows_file::reject_reparse_ancestry(path)?;
        options
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    #[cfg(windows)]
    if private {
        crate::windows_file::validate_private(&file, true)?;
    }
    if !metadata.is_file() || metadata.len() > MAX_CREDENTIAL_BYTES {
        return Err(invalid(
            "inner TLS credential must be a bounded regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: geteuid reads the calling process's effective uid.
        let effective_uid = unsafe { libc::geteuid() };
        if metadata.uid() != 0 && metadata.uid() != effective_uid {
            return Err(invalid(
                "inner TLS credential must be owned by root or the service user",
            ));
        }
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err(invalid(
                "inner TLS credentials must not be writable by group or others",
            ));
        }
        if private && metadata.permissions().mode() & 0o077 != 0 {
            return Err(invalid(
                "inner TLS private key must deny group and other access",
            ));
        }
    }
    let _ = private;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_CREDENTIAL_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CREDENTIAL_BYTES {
        return Err(invalid("inner TLS credential exceeds size limit"));
    }
    Ok(bytes)
}

fn certificates(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    let bytes = credential(path, false)?;
    certificates_from_pem(&bytes)
}

fn certificates_from_pem(bytes: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    if bytes.len() as u64 > MAX_CREDENTIAL_BYTES {
        return Err(invalid("inner TLS certificate chain exceeds size limit"));
    }
    let certs = CertificateDer::pem_slice_iter(bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid("invalid inner TLS certificate PEM"))?;
    if certs.is_empty() {
        return Err(invalid("empty inner TLS certificate chain"));
    }
    Ok(certs)
}

pub(crate) fn key(path: &Path) -> io::Result<PrivateKeyDer<'static>> {
    key_from_pem(&credential(path, true)?)
}

/// Reuse the enrolled inner-TLS credential's protected file checks when the
/// direct QUIC origin requires a client certificate before exposing H3.
/// The inner channel still performs its own registry and lease authorization.
pub fn enrolled_quic_client_identity(
    settings: &ClientSettings,
) -> io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    Ok((certificates(&settings.cert)?, key(&settings.key)?))
}

/// The enrolled certificate chain without opening the private-key file.
/// A keystore identity has no key file; the signer is installed separately.
pub fn enrolled_client_certificate(
    settings: &ClientSettings,
) -> io::Result<Vec<CertificateDer<'static>>> {
    certificates(&settings.cert)
}

fn key_from_pem(bytes: &[u8]) -> io::Result<PrivateKeyDer<'static>> {
    if bytes.len() as u64 > MAX_CREDENTIAL_BYTES {
        return Err(invalid("inner TLS private key exceeds size limit"));
    }
    PrivateKeyDer::from_pem_slice(bytes).map_err(|_| invalid("invalid inner TLS private key PEM"))
}

pub fn load_trust_roots(path: &Path) -> io::Result<RootCertStore> {
    trust_roots_from_pem(&credential(path, false)?)
}

/// Parse trust roots from bytes retained by an independently admitted owner.
/// This never reopens a mutable pathname.
pub fn trust_roots_from_pem(bytes: &[u8]) -> io::Result<RootCertStore> {
    if bytes.len() as u64 > MAX_CREDENTIAL_BYTES {
        return Err(invalid("inner TLS trust roots exceed size limit"));
    }
    let mut roots = RootCertStore::empty();
    for cert in certificates_from_pem(bytes)? {
        roots
            .add(cert)
            .map_err(|_| invalid("invalid inner TLS trust root"))?;
    }
    Ok(roots)
}

/// Public certificate-chain identity using the same bounded trusted reader as
/// TLS configuration. Does not load or export private keys.
pub fn public_certificate_chain_sha256(path: &Path) -> io::Result<[u8; 32]> {
    public_certificate_chain_sha256_pem(&credential(path, false)?)
}

/// Same public chain identity as [`public_certificate_chain_sha256`], from
/// bytes the caller already holds. Does not open a path or load a private key.
pub fn public_certificate_chain_sha256_pem(bytes: &[u8]) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(b"aegis.public-certificate-chain.v1\0");
    for cert in certificates_from_pem(bytes)? {
        hash.update((cert.len() as u64).to_be_bytes());
        hash.update(cert.as_ref());
    }
    Ok(hash.finalize().into())
}

/// Inner device TLS and enrollment TLS: X25519MLKEM768 then X25519, see
/// [`crate::tls_provider::inner`].
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    crate::tls_provider::inner()
}

#[derive(Clone)]
pub struct Client {
    kx_floor: kx_floor_gate::Gate,
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
}

#[derive(Clone)]
pub struct Server {
    kx_floor: kx_floor_gate::Gate,
    fleet_document: PathBuf,
    config: Arc<ServerConfig>,
    allowed_clients: Arc<HashSet<[u8; 32]>>,
    timeout: Duration,
    idle_timeout: Duration,
    handshakes: AdmissionPool,
    sessions: SessionPool,
    registry: Option<registry::RuntimeRegistry>,
    #[cfg(feature = "device-enrollment")]
    group: Option<Arc<crate::group_devices::GroupRuntime>>,
}

/// This control message exists only inside the authenticated TLS channel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    #[default]
    Tcp,
    Udp,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenRequest {
    pub version: u8,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub transport: Transport,
}

impl OpenRequest {
    fn validate(&self) -> io::Result<()> {
        if !(self.version == 1 || (self.version == 2 && self.transport == Transport::Udp))
            || self.port == 0
            || self.host.is_empty()
            || self.host.len() > 253
            || self
                .host
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(invalid("invalid secure channel open request"));
        }
        Ok(())
    }
}

pub async fn write_open<S: AsyncWrite + Unpin>(
    stream: &mut S,
    request: &OpenRequest,
) -> io::Result<()> {
    request.validate()?;
    let bytes = serde_json::to_vec(request).map_err(io::Error::other)?;
    if bytes.len() > MAX_OPEN_BYTES {
        return Err(invalid("secure channel open request too large"));
    }
    stream.write_u16(bytes.len() as u16).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await
}

pub async fn read_open<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<OpenRequest> {
    let length = stream.read_u16().await? as usize;
    if length == 0 || length > MAX_OPEN_BYTES {
        return Err(invalid("secure channel open request too large"));
    }
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await?;
    let request: OpenRequest = serde_json::from_slice(&bytes)
        .map_err(|_| invalid("invalid secure channel open request"))?;
    request.validate()?;
    Ok(request)
}

struct ActivityIo<S> {
    io: S,
    activity: Arc<std::sync::Mutex<tokio::time::Instant>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityIo<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = std::pin::Pin::new(&mut self.io).poll_read(cx, buffer);
        if buffer.filled().len() > before {
            *self.activity.lock().unwrap() = tokio::time::Instant::now();
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityIo<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.io).poll_write(cx, bytes);
        if matches!(result, std::task::Poll::Ready(Ok(n)) if n > 0) {
            *self.activity.lock().unwrap() = tokio::time::Instant::now();
        }
        result
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// One direction of a secure-carrier copy. The gRPC message cap is 64 KiB, so
/// this fills one message per read. The 8 KiB default left the socket short
/// of data between polls on a lossy path.
pub const CARRIER_COPY_CHUNK: usize = 64 * 1024;

/// Bound silent and half-closed sessions without terminating an active transfer.
pub async fn copy_with_idle_timeout<A, B>(
    left: &mut A,
    right: &mut B,
    idle: Duration,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let activity = Arc::new(std::sync::Mutex::new(tokio::time::Instant::now()));
    let mut left = ActivityIo {
        io: left,
        activity: activity.clone(),
    };
    let mut right = ActivityIo {
        io: right,
        activity: activity.clone(),
    };
    let copy = tokio::io::copy_bidirectional_with_sizes(
        &mut left,
        &mut right,
        CARRIER_COPY_CHUNK,
        CARRIER_COPY_CHUNK,
    );
    tokio::pin!(copy);
    let mut deadline = tokio::time::Instant::now() + idle;
    loop {
        tokio::select! {
            result = &mut copy => return result,
            _ = tokio::time::sleep_until(deadline) => {
                deadline = *activity.lock().unwrap() + idle;
                if deadline <= tokio::time::Instant::now() {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "secure channel idle timeout"));
                }
            }
        }
    }
}

#[cfg(test)]
mod admission_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod pq_audit_tests;

#[cfg(all(test, unix))]
mod early_device_tests;

#[cfg(all(test, feature = "device-enrollment"))]
mod kx_floor_compat_tests;
#[cfg(all(test, feature = "device-enrollment"))]
mod kx_floor_fixture;
#[cfg(all(test, feature = "device-enrollment"))]
mod kx_floor_gate_tests;

#[cfg(all(test, feature = "device-enrollment"))]
mod kx_floor_configured_tests;
