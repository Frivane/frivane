//! Per-source rate limiting for auth failures.
//!
//! A source is an IPv4 address or an IPv6 /64 (see `source_prefix`): one
//! subscriber usually holds a whole /64, so a full IPv6 address is not an
//! identity. After `max_failures` within `ban_duration` the source is banned
//! and its connections are dropped immediately.
//!
//! Tracking is best effort and never a reason to refuse. History holds at
//! most `MAX_TRACKED_AUTH_IDENTITIES` sources; when it is full a new failure
//! replaces an older entry (see `failure_history`) and a source that is not
//! tracked is admitted. Refusing unknown sources instead, as before 0.3.52,
//! kept every old window but let one attacker with 4096 addresses lock every
//! new client out. The price of replacement is that an attacker with that
//! many sources can shorten a ban. Such an attacker already had a separate
//! budget per source, so a ban saves work and is not what keeps a credential
//! secret: device keys cannot be guessed, and a legacy shared `auth_token`
//! has to be long and random on its own.
//!
//! Trusted-proxy policy still matches full addresses. So does the exemption
//! of the operator's own first hops (`first_hop_peers`): such an address
//! stands for every client behind it, so it is never banned or counted, and
//! no forwarded header is read from it.

use crate::failure_history::{FailureHistory, Limits};
use crate::first_hop_peers::FirstHopPeers;
use crate::source_prefix::Source;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

const MAX_TRACKED_AUTH_IDENTITIES: usize = 4096;

/// Rate limiter state.
#[derive(Clone)]
pub struct RateLimiter {
    inner: Arc<Mutex<RateLimiterInner>>,
    max_failures: u32,
    enabled: bool,
    trusted_proxies: Arc<Vec<IpCidr>>,
    forwarded_ip_header: Arc<http::header::HeaderName>,
    first_hops: FirstHopPeers,
    operational_log: crate::operational_log::OperationalLogPolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IpCidr {
    network: IpAddr,
    prefix: u8,
}

impl IpCidr {
    fn parse(value: &str) -> Result<Self, String> {
        let (network, prefix) = value
            .split_once('/')
            .ok_or_else(|| format!("trusted proxy CIDR must contain '/': {value}"))?;
        let network: IpAddr = network
            .parse()
            .map_err(|_| format!("invalid trusted proxy address: {network}"))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| format!("invalid trusted proxy prefix: {prefix}"))?;
        let max = if network.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(format!("trusted proxy prefix /{prefix} exceeds /{max}"));
        }
        Ok(Self { network, prefix })
    }

    fn contains(self, candidate: IpAddr) -> bool {
        match (self.network, candidate) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => {
                let shift = 32 - u32::from(self.prefix);
                let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
                u32::from(network) & mask == u32::from(candidate) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                let shift = 128 - u32::from(self.prefix);
                let mask = u128::MAX.checked_shl(shift).unwrap_or(0);
                u128::from(network) & mask == u128::from(candidate) & mask
            }
            _ => false,
        }
    }
}

/// A first hop is the opposite of a trusted proxy, so one address cannot be
/// configured as both. A published first hop inside a trusted range is not a
/// configuration error; it is simply not trusted.
pub(crate) fn validate_first_hops(config: &crate::config::RateLimitConfig) -> anyhow::Result<()> {
    crate::first_hop_peers::validate(&config.first_hop_peers)?;
    for cidr in &config.trusted_proxy_cidrs {
        // A malformed range is reported by the limiter itself.
        let Ok(cidr) = IpCidr::parse(cidr) else {
            continue;
        };
        anyhow::ensure!(
            !config
                .first_hop_peers
                .iter()
                .any(|ip| cidr.contains(*ip) || cidr.contains(ip.to_canonical())),
            "a first_hop_peers address is inside trusted_proxy_cidrs"
        );
    }
    Ok(())
}

struct RateLimiterInner {
    history: FailureHistory,
    saturation_warned: bool,
}

impl RateLimiterInner {
    fn prune_expired(&mut self, now: Instant) {
        self.history.prune(now);
        if self.history.len() < MAX_TRACKED_AUTH_IDENTITIES {
            self.saturation_warned = false;
        }
    }

    /// One warning per saturation episode.
    fn note_saturation(&mut self) {
        if !self.saturation_warned {
            tracing::warn!(
                event_code = "auth_failure_history_saturated",
                tracked_identities = self.history.len(),
                maximum = MAX_TRACKED_AUTH_IDENTITIES,
                "auth failure history full; older entries are replaced"
            );
            self.saturation_warned = true;
        }
    }
}

impl RateLimiter {
    pub fn new(max_failures: u32, ban_duration_secs: u64, enabled: bool) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RateLimiterInner {
                history: FailureHistory::new(Limits {
                    capacity: MAX_TRACKED_AUTH_IDENTITIES,
                    threshold: max_failures,
                    window: Duration::from_secs(ban_duration_secs),
                }),
                saturation_warned: false,
            })),
            max_failures,
            enabled,
            trusted_proxies: Arc::new(Vec::new()),
            forwarded_ip_header: Arc::new(http::header::HeaderName::from_static(
                "cf-connecting-ip",
            )),
            first_hops: FirstHopPeers::default(),
            operational_log: crate::operational_log::OperationalLogPolicy::default(),
        }
    }

    /// The limiter of the relay's public listeners.
    pub(crate) fn from_config(config: &crate::config::ServerConfig) -> anyhow::Result<Self> {
        Self::for_direct_listener(config)?.with_trusted_proxies(
            &config.rate_limit.trusted_proxy_cidrs,
            &config.rate_limit.forwarded_ip_header,
        )
    }

    /// The limiter of a listener that no reverse proxy fronts.
    pub(crate) fn for_direct_listener(
        config: &crate::config::ServerConfig,
    ) -> anyhow::Result<Self> {
        Ok(Self::new(
            config.rate_limit.max_auth_failures_per_ip,
            config.rate_limit.ban_duration_secs,
            config.rate_limit.enabled,
        )
        .with_operational_log(config.logging.policy())
        .with_first_hops(FirstHopPeers::of_relay(config)?))
    }

    pub(crate) fn with_first_hops(mut self, first_hops: FirstHopPeers) -> Self {
        self.first_hops = first_hops;
        self
    }

    pub(crate) fn first_hops(&self) -> FirstHopPeers {
        self.first_hops.clone()
    }

    pub(crate) fn with_operational_log(
        mut self,
        policy: crate::operational_log::OperationalLogPolicy,
    ) -> Self {
        self.operational_log = policy;
        self
    }

    pub fn with_trusted_proxies(
        mut self,
        cidrs: &[String],
        forwarded_ip_header: &str,
    ) -> anyhow::Result<Self> {
        let parsed = cidrs
            .iter()
            .map(|cidr| IpCidr::parse(cidr).map_err(anyhow::Error::msg))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let header = http::header::HeaderName::from_bytes(forwarded_ip_header.as_bytes())
            .map_err(|error| anyhow::anyhow!("invalid rate_limit.forwarded_ip_header: {error}"))?;
        self.trusted_proxies = Arc::new(parsed);
        self.forwarded_ip_header = Arc::new(header);
        Ok(self)
    }

    /// A first hop inside a trusted range is still not trusted: its clients
    /// write the header.
    pub fn is_trusted_proxy(&self, peer: IpAddr) -> bool {
        !self.first_hops.contains(peer) && self.in_trusted_range(peer)
    }

    fn in_trusted_range(&self, peer: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|cidr| cidr.contains(peer))
    }

    /// Connection-level identity is available only for direct peers. A trusted
    /// proxy is intentionally not put into a shared ban bucket before an HTTP
    /// request supplies the end-client identity. A first hop never has one.
    pub fn socket_identity(&self, peer: SocketAddr) -> Option<IpAddr> {
        let ip = peer.ip();
        (!self.first_hops.contains(ip) && !self.in_trusted_range(ip)).then_some(ip)
    }

    /// The address that per-client limits apply to. For a first hop this is
    /// its own address: quotas give it a group share, and `is_banned` and
    /// `record_failure` ignore it.
    pub fn http_identity(&self, peer: SocketAddr, headers: &http::HeaderMap) -> Option<IpAddr> {
        let forwarded = headers
            .get(self.forwarded_ip_header.as_ref())
            .and_then(|value| value.to_str().ok());
        self.forwarded_identity(peer, forwarded)
    }

    pub fn http1_identity(&self, peer: SocketAddr, request: &[u8]) -> Option<IpAddr> {
        if !self.is_trusted_proxy(peer.ip()) {
            return Some(peer.ip());
        }
        let Ok(request) = std::str::from_utf8(request) else {
            return None;
        };
        let wanted = self.forwarded_ip_header.as_str();
        let forwarded = request.lines().skip(1).find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case(wanted)
                .then_some(value.trim())
        });
        self.forwarded_identity(peer, forwarded)
    }

    fn forwarded_identity(&self, peer: SocketAddr, forwarded: Option<&str>) -> Option<IpAddr> {
        if !self.is_trusted_proxy(peer.ip()) {
            return Some(peer.ip());
        }
        match forwarded.and_then(|value| value.trim().parse::<IpAddr>().ok()) {
            Some(client) => Some(client),
            None => {
                crate::operational_log::warn_failure(
                    self.operational_log,
                    crate::operational_log::FailureStage::RateLimit,
                    crate::operational_log::FailureReason::RequestFailed,
                    Some(peer),
                    &self.forwarded_ip_header,
                );
                // Keep malformed trusted-proxy requests outside valid client
                // buckets. The edge itself must never become the fallback key.
                None
            }
        }
    }

    pub(crate) fn source_of(&self, identity: Option<IpAddr>) -> Source {
        identity.map_or(Source::Unknown, |ip| self.first_hops.source_of(ip))
    }

    pub async fn is_socket_banned(&self, peer: SocketAddr) -> bool {
        match self.socket_identity(peer) {
            Some(identity) => self.is_banned(identity).await,
            None => false,
        }
    }

    pub async fn record_socket_failure(&self, peer: SocketAddr) {
        if let Some(identity) = self.socket_identity(peer) {
            self.record_failure(identity).await;
        }
    }

    /// Whether the source of `ip` is currently banned. A source that is not
    /// tracked is never banned, even while the history is full, and neither is
    /// a first hop.
    pub async fn is_banned(&self, ip: IpAddr) -> bool {
        self.is_banned_at(ip, Instant::now()).await
    }

    async fn is_banned_at(&self, ip: IpAddr, now: Instant) -> bool {
        if !self.enabled || self.first_hops.contains(ip) {
            return false;
        }
        let mut inner = self.inner.lock().await;
        inner.prune_expired(now);
        inner.history.reached(Source::of(ip))
    }

    /// Record an auth failure from the source of `ip`. A failure behind a
    /// first hop names no client, so it is not recorded.
    pub async fn record_failure(&self, ip: IpAddr) {
        self.record_failure_at(ip, Instant::now()).await;
    }

    async fn record_failure_at(&self, ip: IpAddr, now: Instant) {
        if !self.enabled || self.first_hops.contains(ip) {
            return;
        }
        let mut inner = self.inner.lock().await;
        inner.prune_expired(now);
        let recorded = inner.history.record(Source::of(ip), now);
        if recorded.evicted {
            inner.note_saturation();
        }
        if recorded.count >= self.max_failures {
            crate::operational_log::warn_counted(
                self.operational_log,
                crate::operational_log::FailureStage::RateLimit,
                crate::operational_log::FailureReason::AuthFailureLimit,
                Some(SocketAddr::new(ip, 0)),
                recorded.count as usize,
                &ip,
            );
        }
    }

    /// Periodic cleanup of expired entries (call from background task).
    pub async fn cleanup(&self) {
        self.cleanup_at(Instant::now()).await;
    }

    /// Cleanup and a fresh look at the published first hops, every minute.
    pub(crate) fn spawn_maintenance(&self) -> crate::lifecycle::OwnedTask<()> {
        let limiter = self.clone();
        crate::lifecycle::OwnedTask(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                limiter.maintain().await;
            }
        }))
    }

    pub(crate) async fn maintain(&self) {
        self.cleanup().await;
        self.first_hops.refresh_off_thread().await;
    }

    async fn cleanup_at(&self, now: Instant) {
        self.inner.lock().await.prune_expired(now);
    }
}

#[cfg(test)]
mod first_hop_tests;
#[cfg(test)]
mod history_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn not_banned_initially() {
        let rl = RateLimiter::new(3, 300, true);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        assert!(!rl.is_banned(ip).await);
    }

    #[tokio::test]
    async fn banned_after_max_failures() {
        let rl = RateLimiter::new(3, 300, true);
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        rl.record_failure(ip).await;
        rl.record_failure(ip).await;
        assert!(!rl.is_banned(ip).await);
        rl.record_failure(ip).await; // 3rd failure
        assert!(rl.is_banned(ip).await);
    }

    #[tokio::test]
    async fn different_ips_independent() {
        let rl = RateLimiter::new(2, 300, true);
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        rl.record_failure(ip1).await;
        rl.record_failure(ip1).await;
        assert!(rl.is_banned(ip1).await);
        assert!(!rl.is_banned(ip2).await);
    }

    #[tokio::test]
    async fn disabled_never_bans() {
        let rl = RateLimiter::new(1, 300, false);
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        rl.record_failure(ip).await;
        rl.record_failure(ip).await;
        assert!(!rl.is_banned(ip).await);
    }

    #[tokio::test]
    async fn cleanup_removes_expired() {
        let rl = RateLimiter::new(3, 0, true); // ban_duration = 0 = instant expiry
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        rl.record_failure(ip).await;
        rl.cleanup().await;
        assert_eq!(rl.inner.lock().await.history.len(), 0);
    }

    #[tokio::test]
    async fn trusted_proxy_clients_have_independent_ban_buckets() {
        let rl = RateLimiter::new(2, 300, true)
            .with_trusted_proxies(&["203.0.113.0/24".into()], "cf-connecting-ip")
            .unwrap();
        let edge: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let mut first_headers = http::HeaderMap::new();
        first_headers.insert("cf-connecting-ip", "198.51.100.10".parse().unwrap());
        let mut second_headers = http::HeaderMap::new();
        second_headers.insert("cf-connecting-ip", "198.51.100.11".parse().unwrap());
        let first = rl.http_identity(edge, &first_headers).unwrap();
        let second = rl.http_identity(edge, &second_headers).unwrap();
        assert_ne!(first, second);
        rl.record_failure(first).await;
        rl.record_failure(first).await;
        assert!(rl.is_banned(first).await);
        assert!(!rl.is_banned(second).await);
        assert!(!rl.is_banned(edge.ip()).await);
        assert!(!rl.is_socket_banned(edge).await);
    }

    #[test]
    fn direct_peer_cannot_spoof_forwarded_identity() {
        let rl = RateLimiter::new(2, 300, true)
            .with_trusted_proxies(&["203.0.113.0/24".into()], "cf-connecting-ip")
            .unwrap();
        let direct: SocketAddr = "192.0.2.55:443".parse().unwrap();
        let mut headers = http::HeaderMap::new();
        headers.insert("cf-connecting-ip", "1.1.1.1".parse().unwrap());
        assert_eq!(rl.http_identity(direct, &headers), Some(direct.ip()));
    }

    #[test]
    fn trusted_proxy_without_valid_identity_never_falls_back_to_edge_key() {
        let rl = RateLimiter::new(2, 300, true)
            .with_trusted_proxies(&["203.0.113.0/24".into()], "cf-connecting-ip")
            .unwrap();
        let edge: SocketAddr = "203.0.113.10:443".parse().unwrap();
        assert_eq!(rl.http_identity(edge, &http::HeaderMap::new()), None);
        assert_eq!(rl.http1_identity(edge, b"GET / HTTP/1.1\r\n\r\n"), None);
        assert_eq!(rl.socket_identity(edge), None);
    }

    #[test]
    fn invalid_trusted_proxy_config_fails_closed() {
        assert!(RateLimiter::new(2, 300, true)
            .with_trusted_proxies(&["203.0.113.0/99".into()], "cf-connecting-ip")
            .is_err());
        assert!(RateLimiter::new(2, 300, true)
            .with_trusted_proxies(&[], "bad header")
            .is_err());
    }
}
