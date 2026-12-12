use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

const EXPECTED_HISTORY_CAPACITY: usize = 4096;

/// Addresses inside one IPv6 /64, as one subscriber holds them.
fn same_prefix_ipv6(index: usize) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(
        0x20010db8000000000000000000000000_u128 + index as u128,
    ))
}

/// Addresses that each lie in their own IPv6 /64.
fn synthetic_ipv6(index: usize) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(
        0x20010db8000000000000000000000001_u128 + ((index as u128) << 64),
    ))
}

fn synthetic_ipv4(index: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(0xc612_0000 + index as u32))
}

async fn tracked(rl: &RateLimiter) -> usize {
    let inner = rl.inner.lock().await;
    inner.history.assert_consistent();
    inner.history.len()
}

async fn failures(rl: &RateLimiter, ip: IpAddr) -> u32 {
    rl.inner.lock().await.history.count(Source::of(ip))
}

/// The attack of the 0.3.51 audit: one failure from each of 4096 addresses of
/// a single /64 used to fill the history and refuse every unknown client.
#[tokio::test]
async fn one_ipv6_prefix_cannot_fill_the_history_or_lock_out_a_new_client() {
    let rl = RateLimiter::new(3, 300, true);
    let now = Instant::now();
    for index in 0..EXPECTED_HISTORY_CAPACITY {
        rl.record_failure_at(same_prefix_ipv6(index), now).await;
    }
    assert_eq!(tracked(&rl).await, 1, "a /64 is one source");
    for fresh in ["198.51.100.25", "2001:db8:ffff::1"] {
        assert!(!rl.is_banned_at(fresh.parse().unwrap(), now).await);
    }
    assert!(
        rl.is_banned_at(same_prefix_ipv6(EXPECTED_HISTORY_CAPACITY + 1), now)
            .await,
        "a fresh address of the banned /64 is the same offender"
    );
}

/// The same attack from 4096 distinct IPv4 addresses. Saturation itself is
/// never a refusal, and a repeated offender is still banned under it.
#[tokio::test]
async fn saturation_admits_unknown_sources_and_still_bans_a_repeated_offender() {
    let rl = RateLimiter::new(2, 300, true);
    let now = Instant::now();
    for index in 0..EXPECTED_HISTORY_CAPACITY {
        rl.record_failure_at(synthetic_ipv4(index), now).await;
    }
    assert_eq!(tracked(&rl).await, EXPECTED_HISTORY_CAPACITY);
    let fresh = "203.0.113.25".parse().unwrap();
    assert!(
        !rl.is_banned_at(fresh, now).await,
        "a client without failures must be admitted while the history is full"
    );
    let offender = "203.0.113.66".parse().unwrap();
    rl.record_failure_at(offender, now).await;
    assert!(!rl.is_banned_at(offender, now).await);
    rl.record_failure_at(offender, now).await;
    assert!(rl.is_banned_at(offender, now).await);
    assert!(!rl.is_banned_at(fresh, now).await);
    assert_eq!(tracked(&rl).await, EXPECTED_HISTORY_CAPACITY);
    assert!(rl.inner.lock().await.saturation_warned);
}

/// Pressure from one-off sources replaces other one-off sources, so an older
/// ban survives any number of them while memory stays bounded.
#[tokio::test]
async fn auth_history_bounds_rotating_ipv6_failures_and_keeps_an_older_ban() {
    let rl = RateLimiter::new(2, 300, true);
    let start = Instant::now();
    let banned = synthetic_ipv6(0);
    rl.record_failure_at(banned, start).await;
    rl.record_failure_at(banned, start).await;
    let now = start + Duration::from_secs(1);
    for index in 1..(2 * EXPECTED_HISTORY_CAPACITY + 513) {
        rl.record_failure_at(synthetic_ipv6(index), now).await;
    }
    assert_eq!(tracked(&rl).await, EXPECTED_HISTORY_CAPACITY);
    assert!(
        rl.is_banned_at(banned, now).await,
        "history pressure must preserve active bans"
    );
}

#[tokio::test]
async fn auth_history_expiry_empties_both_indexes_and_restarts_the_count() {
    let rl = RateLimiter::new(2, 300, true);
    let now = Instant::now();
    for index in 0..=EXPECTED_HISTORY_CAPACITY {
        rl.record_failure_at(synthetic_ipv6(index), now).await;
    }
    let unknown = "198.51.100.25".parse().unwrap();
    assert!(rl.inner.lock().await.saturation_warned);
    assert!(
        !rl.is_banned_at(unknown, now + Duration::from_secs(299))
            .await
    );
    assert_eq!(tracked(&rl).await, EXPECTED_HISTORY_CAPACITY);
    assert!(
        !rl.is_banned_at(unknown, now + Duration::from_secs(300))
            .await
    );
    assert_eq!(tracked(&rl).await, 0);
    assert!(!rl.inner.lock().await.saturation_warned);
    for seconds in [300, 301] {
        rl.record_failure_at(unknown, now + Duration::from_secs(seconds))
            .await;
    }
    assert!(
        rl.is_banned_at(unknown, now + Duration::from_secs(599))
            .await
    );
    assert!(
        !rl.is_banned_at(unknown, now + Duration::from_secs(600))
            .await
    );
}

#[tokio::test]
async fn auth_history_new_failure_reclaims_expired_capacity_without_cleanup_task() {
    let rl = RateLimiter::new(2, 300, true);
    let now = Instant::now();
    for index in 0..EXPECTED_HISTORY_CAPACITY {
        rl.record_failure_at(synthetic_ipv6(index), now).await;
    }
    let fresh = "192.0.2.40".parse().unwrap();
    rl.record_failure_at(fresh, now + Duration::from_secs(300))
        .await;
    assert_eq!(tracked(&rl).await, 1);
    assert_eq!(failures(&rl, fresh).await, 1);
    assert!(!rl.inner.lock().await.saturation_warned);
}

#[tokio::test]
async fn auth_history_repeated_failures_do_not_extend_window() {
    let rl = RateLimiter::new(3, 300, true);
    let now = Instant::now();
    let ip = synthetic_ipv6(15);
    for seconds in 0..200 {
        rl.record_failure_at(ip, now + Duration::from_secs(seconds))
            .await;
    }
    assert_eq!(tracked(&rl).await, 1);
    assert_eq!(failures(&rl, ip).await, 200);
    assert!(rl.is_banned_at(ip, now + Duration::from_secs(299)).await);
    assert!(!rl.is_banned_at(ip, now + Duration::from_secs(300)).await);
    rl.record_failure_at(ip, now + Duration::from_secs(300))
        .await;
    assert_eq!(tracked(&rl).await, 1);
    assert_eq!(failures(&rl, ip).await, 1);
}

#[tokio::test]
async fn auth_history_cleanup_preserves_unexpired_neighbouring_prefix() {
    let rl = RateLimiter::new(2, 300, true);
    let now = Instant::now();
    let first = synthetic_ipv6(10);
    let adjacent = synthetic_ipv6(11);
    rl.record_failure_at(first, now).await;
    rl.record_failure_at(first, now).await;
    rl.record_failure_at(adjacent, now + Duration::from_secs(100))
        .await;
    assert!(rl.is_banned_at(first, now + Duration::from_secs(100)).await);
    assert!(
        !rl.is_banned_at(adjacent, now + Duration::from_secs(100))
            .await
    );
    rl.cleanup_at(now + Duration::from_secs(300)).await;
    assert_eq!(tracked(&rl).await, 1);
    assert!(!rl.is_banned_at(first, now + Duration::from_secs(300)).await);
    assert_eq!(failures(&rl, adjacent).await, 1);
}

/// A dual-stack listener reports an IPv4 peer as a mapped IPv6 address.
#[tokio::test]
async fn mapped_ipv4_shares_the_ban_of_its_ipv4_address() {
    let rl = RateLimiter::new(1, 300, true);
    rl.record_failure("::ffff:198.51.100.7".parse().unwrap())
        .await;
    assert!(rl.is_banned("198.51.100.7".parse().unwrap()).await);
    assert!(!rl.is_banned("::ffff:198.51.100.8".parse().unwrap()).await);
}

#[tokio::test]
async fn auth_history_saturation_preserves_trusted_proxy_and_shared_ip_policy() {
    let rl = RateLimiter::new(1, 300, true)
        .with_trusted_proxies(&["203.0.113.0/24".into()], "cf-connecting-ip")
        .unwrap();
    let now = Instant::now();
    let edge: SocketAddr = "203.0.113.10:443".parse().unwrap();
    for index in 0..=EXPECTED_HISTORY_CAPACITY {
        rl.record_failure_at(synthetic_ipv6(index), now).await;
    }
    let known: IpAddr = "198.51.100.10".parse().unwrap();
    rl.record_failure_at(known, now).await;
    let mut headers = http::HeaderMap::new();
    headers.insert("cf-connecting-ip", "198.51.100.10".parse().unwrap());
    assert!(
        rl.is_banned_at(rl.http_identity(edge, &headers).unwrap(), now)
            .await
    );
    headers.insert("cf-connecting-ip", "198.51.100.11".parse().unwrap());
    assert!(
        !rl.is_banned_at(rl.http_identity(edge, &headers).unwrap(), now)
            .await
    );
    assert_eq!(rl.socket_identity(edge), None);
    assert_eq!(rl.http_identity(edge, &http::HeaderMap::new()), None);
    assert!(!rl.is_socket_banned(edge).await);
    let first: SocketAddr = "198.51.100.10:40000".parse().unwrap();
    let second: SocketAddr = "198.51.100.10:40001".parse().unwrap();
    assert_eq!(rl.socket_identity(first), rl.socket_identity(second));
    let direct: SocketAddr = "192.0.2.9:443".parse().unwrap();
    assert_eq!(rl.http_identity(direct, &headers), Some(direct.ip()));
    assert_eq!(tracked(&rl).await, EXPECTED_HISTORY_CAPACITY);
}
