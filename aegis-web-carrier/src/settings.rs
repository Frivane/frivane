use crate::rejected;
use http::HeaderValue;
use serde::{Deserialize, Serialize};
use std::{
    fmt, io,
    net::SocketAddr,
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const KEY_HEADER: &str = "x-aegis-bridge-key";
pub const CONTENT_TYPE: &str = "application/octet-stream";
/// A quiet session's empty POST is held for a random time in this range,
/// drawn per request, unless bytes or an upload end it sooner.
pub(crate) const LONG_POLL_HOLD_MIN: Duration = Duration::from_secs(10);
pub(crate) const LONG_POLL_HOLD_MAX: Duration = Duration::from_secs(25);
/// The deepest request window an operator may set. Every client accepts any
/// advertised window up to this, whatever its own `Limits::in_flight`.
pub const MAX_IN_FLIGHT: usize = 16;

fn valid_authority(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && matches!(
            rustls::pki_types::ServerName::try_from(value.to_owned()),
            Ok(rustls::pki_types::ServerName::DnsName(_))
        )
}
fn valid_path(value: &str) -> bool {
    value.len() > 1
        && value.len() <= 256
        && value.starts_with('/')
        && !value.contains("//")
        && !value.split('/').any(|part| matches!(part, "." | ".."))
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}
fn clean_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path.components().all(|c| {
            matches!(
                c,
                Component::Prefix(_) | Component::RootDir | Component::Normal(_)
            )
        })
}
pub(crate) fn now_ms() -> io::Result<u64> {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| rejected())?
            .as_millis(),
    )
    .map_err(|_| rejected())
}

/// Deterministic private identity-directory sidecar, independent of the device key.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClientSettings {
    pub authority: String,
    pub descriptor_path: String,
    pub credential_file: PathBuf,
}
impl ClientSettings {
    pub fn validate(&self) -> io::Result<()> {
        if !valid_authority(&self.authority)
            || !valid_path(&self.descriptor_path)
            || !clean_absolute(&self.credential_file)
        {
            return Err(rejected());
        }
        Ok(())
    }
    /// The caller must supply the platform's trusted-owner/private-ACL reader.
    /// Both the sidecar and key are read through that reader before any dial.
    pub fn load_with(
        path: &Path,
        mut private_read: impl FnMut(&Path, usize) -> io::Result<Zeroizing<Vec<u8>>>,
    ) -> io::Result<(Self, Credential)> {
        if !clean_absolute(path) {
            return Err(rejected());
        }
        let bytes = private_read(path, 4096)?;
        if bytes.len() > 4096 {
            return Err(rejected());
        }
        let settings: Self = toml::from_str(std::str::from_utf8(&bytes).map_err(|_| rejected())?)
            .map_err(|_| rejected())?;
        settings.validate()?;
        let key = Credential::from_private_bytes(private_read(&settings.credential_file, 65)?)?;
        Ok((settings, key))
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSettings {
    pub client: ClientSettings,
    /// Explicit public inline HTML; never a filesystem path.
    pub site_html: String,
    /// Explicit measured templates; empty retains the legacy-only service.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fetch_contracts: Vec<aegis_core::fetch_post::FetchPostContract>,
}
impl ServerSettings {
    pub fn validate(&self) -> io::Result<()> {
        self.client.validate()?;
        if self.fetch_contracts.len() > 3 {
            return Err(crate::fetch::refused());
        }
        let mut platforms = std::collections::BTreeSet::new();
        for contract in &self.fetch_contracts {
            crate::fetch::validate(contract)?;
            if !platforms.insert(contract.value("sec-ch-ua-platform")) {
                return Err(crate::fetch::refused());
            }
        }
        if self.site_html.is_empty() || self.site_html.len() > 64 * 1024 {
            return Err(rejected());
        }
        Ok(())
    }
}

/// Redacted admission key, distinct from inner device authentication.
#[derive(Clone)]
pub struct Credential(std::sync::Arc<Zeroizing<[u8; 64]>>);
impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credential([redacted])")
    }
}
impl Credential {
    pub(crate) fn fetch_body(&self, body: bytes::Bytes) -> io::Result<bytes::Bytes> {
        let size = crate::fetch::PREFIX
            .checked_add(body.len())
            .ok_or_else(crate::fetch::refused)?;
        if size > aegis_core::fetch_post::MAX_FETCH_BODY {
            return Err(crate::fetch::refused());
        }
        let mut result = Vec::with_capacity(size);
        result.extend_from_slice(crate::fetch::MAGIC);
        result.extend_from_slice(self.0.as_slice());
        result.extend_from_slice(&body);
        Ok(bytes::Bytes::from(result))
    }

    pub(crate) fn open_fetch(&self, body: bytes::Bytes) -> io::Result<bytes::Bytes> {
        if body.len() < crate::fetch::PREFIX
            || body.len() > aegis_core::fetch_post::MAX_FETCH_BODY
            || &body[..4] != crate::fetch::MAGIC
            || !bool::from(self.0.as_slice().ct_eq(&body[4..crate::fetch::PREFIX]))
        {
            return Err(crate::fetch::refused());
        }
        Ok(body.slice(crate::fetch::PREFIX..))
    }

    pub fn from_private_bytes(raw: Zeroizing<Vec<u8>>) -> io::Result<Self> {
        let value = raw.strip_suffix(b"\n").unwrap_or(&raw);
        if value.len() != 64
            || value.iter().all(|b| *b == b'0')
            || value
                .iter()
                .any(|b| !b.is_ascii_digit() && !(b'a'..=b'f').contains(b))
        {
            return Err(rejected());
        }
        let mut bytes = Zeroizing::new([0; 64]);
        bytes.copy_from_slice(value);
        Ok(Self(std::sync::Arc::new(bytes)))
    }
    pub fn header_value(&self) -> HeaderValue {
        let mut value = HeaderValue::from_bytes(self.0.as_slice()).expect("validated key");
        value.set_sensitive(true);
        value
    }
    pub(crate) fn admits<T>(&self, request: &http::Request<T>, authority: &str) -> bool {
        request.method() == http::Method::POST
            && request.uri().scheme_str() == Some("https")
            && request
                .uri()
                .authority()
                .is_some_and(|a| a.as_str() == authority)
            && !request.headers().contains_key("host")
            && request.headers().get_all("content-type").iter().count() == 1
            && request
                .headers()
                .get("content-type")
                .is_some_and(|h| h == CONTENT_TYPE)
            && request.headers().get_all(KEY_HEADER).iter().count() == 1
            && request.headers().get(KEY_HEADER).is_some_and(|h| {
                h.as_bytes().len() == 64 && bool::from(self.0.as_slice().ct_eq(h.as_bytes()))
            })
    }
}

/// Delivered only through verified HTTPS with exact admission; contains no key.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    pub version: u8,
    pub authority: String,
    pub ingress: SocketAddr,
    pub path: String,
    pub generation: u64,
    pub expires_unix_ms: u64,
    pub frame_bytes: usize,
    /// Operator-chosen number of HTTP requests the client may keep in flight
    /// on this ingress. The server advertises it; the client does not guess.
    pub in_flight: usize,
}
impl Descriptor {
    pub fn validate(&self, settings: &ClientSettings, limits: &Limits) -> io::Result<()> {
        settings.validate()?;
        limits.validate()?;
        let now = now_ms()?;
        if self.version != 1
            || self.authority != settings.authority
            || !valid_path(&self.path)
            || self.path == settings.descriptor_path
            || self.ingress.port() == 0
            || self.ingress.ip().is_unspecified()
            || self.ingress.ip().is_multicast()
            || self.generation == 0
            || self.expires_unix_ms <= now
            || self.expires_unix_ms - now > 600_000
            || self.frame_bytes == 0
            || self.frame_bytes > limits.frame_bytes
            || self.in_flight < 2
            || self.in_flight > MAX_IN_FLIGHT
        {
            return Err(crate::descriptor_rejected());
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct Limits {
    pub tcp_rotation: crate::TcpRotationSettings,
    pub frame_bytes: usize,
    pub max_sessions: usize,
    pub max_connections: usize,
    pub max_requests: usize,
    pub request_timeout: Duration,
    pub poll_interval: Duration,
    /// How many web-response POSTs one session may have in flight. The carrier
    /// operator sets this; the descriptor repeats it to the client. At least
    /// two: one held empty POST plus the upload that wakes it. A client
    /// follows the descriptor up to [`MAX_IN_FLIGHT`] and ignores its own.
    pub in_flight: usize,
    pub unauthenticated_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_lifetime: Duration,
    pub descriptor_lifetime: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            tcp_rotation: crate::TcpRotationSettings::default(),
            frame_bytes: 16 * 1024,
            max_sessions: 64,
            max_connections: 32,
            max_requests: 128,
            request_timeout: Duration::from_secs(5),
            poll_interval: Duration::from_millis(20),
            // Four POSTs of at most one 16 KiB frame: enough to cover a
            // 50–150 ms path without looking like a bulk tunnel.
            in_flight: 4,
            unauthenticated_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(60),
            max_lifetime: Duration::from_secs(3600),
            descriptor_lifetime: Duration::from_secs(300),
        }
    }
}
impl Limits {
    pub fn validate(&self) -> io::Result<()> {
        self.tcp_rotation.validate().map_err(|_| rejected())?;
        if self.frame_bytes == 0
            || self.frame_bytes > 32 * 1024
            || self.max_sessions == 0
            || self.max_sessions > 1024
            || self.max_connections == 0
            || self.max_connections > 1024
            || self.max_requests == 0
            || self.max_requests > 4096
            || self.request_timeout.is_zero()
            || self.request_timeout > Duration::from_secs(30)
            || self.poll_interval < Duration::from_millis(1)
            || self.poll_interval > Duration::from_secs(1)
            || self.in_flight < 2
            || self.in_flight > MAX_IN_FLIGHT
            || self.unauthenticated_timeout.is_zero()
            || self.unauthenticated_timeout > Duration::from_secs(10)
            || self.idle_timeout.is_zero()
            || self.idle_timeout > Duration::from_secs(300)
            || self.max_lifetime.is_zero()
            || self.max_lifetime > Duration::from_secs(3600)
            || self.descriptor_lifetime.is_zero()
            || self.descriptor_lifetime > Duration::from_secs(600)
        {
            return Err(rejected());
        }
        Ok(())
    }
}
