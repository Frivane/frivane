//! The operator's first hop is an address without a client identity.
use super::*;

const HOP: &str = "198.51.100.7";

fn limiter(trusted: &[String]) -> RateLimiter {
    RateLimiter::new(2, 300, true)
        .with_trusted_proxies(trusted, "cf-connecting-ip")
        .unwrap()
        .with_first_hops(FirstHopPeers::load(&[HOP.parse().unwrap()], None).unwrap())
}

#[tokio::test]
async fn failures_behind_a_first_hop_ban_nobody() {
    let rl = limiter(&[]);
    let hop: SocketAddr = format!("{HOP}:40000").parse().unwrap();
    for _ in 0..10 {
        rl.record_failure(hop.ip()).await;
        rl.record_socket_failure(hop).await;
    }
    assert!(!rl.is_banned(hop.ip()).await);
    assert!(!rl.is_socket_banned(hop).await);
    assert_eq!(rl.inner.lock().await.history.len(), 0);
    // A neighbour without the setting is still one client.
    let direct: IpAddr = "198.51.100.8".parse().unwrap();
    rl.record_failure(direct).await;
    rl.record_failure(direct).await;
    assert!(rl.is_banned(direct).await);
}

/// The reason a first hop must not be a trusted proxy: its clients write the
/// header, so trusting it would let one of them ban any address it names.
#[tokio::test]
async fn a_header_forwarded_by_a_first_hop_is_never_an_identity() {
    // Even when a trusted range happens to cover the published address.
    for trusted in [vec![], vec!["198.51.100.0/24".to_string()]] {
        let rl = limiter(&trusted);
        let hop: SocketAddr = format!("{HOP}:40000").parse().unwrap();
        let victim: IpAddr = "203.0.113.50".parse().unwrap();
        let mut headers = http::HeaderMap::new();
        headers.insert("cf-connecting-ip", "203.0.113.50".parse().unwrap());
        let http1 = b"GET / HTTP/1.1\r\nCF-Connecting-IP: 203.0.113.50\r\n\r\n";
        assert!(!rl.is_trusted_proxy(hop.ip()));
        assert_eq!(rl.socket_identity(hop), None);
        assert_eq!(rl.source_of(None), Source::Unknown);
        assert_eq!(rl.source_of(Some(hop.ip())), Source::FirstHop(hop.ip()));
        for identity in [
            rl.http_identity(hop, &headers),
            rl.http1_identity(hop, http1),
        ] {
            assert_eq!(identity, Some(hop.ip()));
            for _ in 0..5 {
                rl.record_failure(identity.unwrap()).await;
            }
        }
        assert!(!rl.is_banned(victim).await);
        assert!(!rl.is_banned(hop.ip()).await);
    }
}

#[test]
fn one_address_cannot_be_both_a_first_hop_and_a_trusted_proxy() {
    let mut config = crate::config::RateLimitConfig {
        first_hop_peers: vec![HOP.parse().unwrap()],
        trusted_proxy_cidrs: vec!["203.0.113.0/24".into()],
        ..Default::default()
    };
    validate_first_hops(&config).unwrap();
    config.trusted_proxy_cidrs.push("198.51.100.0/24".into());
    assert!(validate_first_hops(&config).is_err());
}
