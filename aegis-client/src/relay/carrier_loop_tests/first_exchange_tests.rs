use super::*;

/// Wide/full-tun's per-flow entry (`run_relay_tunnel` / `run_relay_udp_flow`)
/// on loopback. RTT 0 is a direct socket. RTT 50 ms is a 25 ms hold on each
/// byte flight; the kernel handshake to the delay proxy is not held. Each
/// sample is the time from the first offered payload byte to the first
/// response byte. The same flow's second exchange has no setup.
#[tokio::test]
async fn new_flow_first_exchange_on_delayed_loopback() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let mut cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).unwrap();
    cfg.auth_token.clear();
    cfg.limits.read_timeout_ms = 20_000;
    cfg.limits.write_timeout_ms = 20_000;
    if let Some(inner) = cfg.transport.inner_tls.as_mut() {
        inner.handshake_timeout_ms = 20_000;
        inner.idle_timeout_ms = 20_000;
    }
    let (address, _server) = start_server(cfg).await;
    for half_ms in [0u64, 25] {
        let half = Duration::from_millis(half_ms);
        let bare = bare_echo_rtt(half).await;
        let proxy = ByteDelay::start(address, half).await;
        let mut relay = client(&fixture, None);
        relay.server = proxy.address.to_string();
        relay.connect_timeout_ms = 15_000;
        let before = proxy.connects();
        super::super::secure::phase_marks::clear();
        let (tcp_first, marks) = tcp_exchanges(&relay, 2).await;
        let phases = format_phases(&marks);
        assert_fresh_carrier_flights(&marks, bare, half_ms);
        assert_eq!(proxy.connects() - before, 1, "first TCP opens one carrier");
        let (tcp_next, _) = tcp_exchanges(&relay, 2).await;
        assert_eq!(proxy.connects() - before, 1, "later TCP reuses its carrier");
        let udp_first = udp_exchanges(&relay, 2).await;
        let partitions = if cfg!(feature = "udp-quic-datagram") {
            2
        } else {
            1
        };
        assert_eq!(
            proxy.connects() - before,
            partitions,
            "first UDP uses its partition"
        );
        let udp_next = udp_exchanges(&relay, 2).await;
        let connects = proxy.connects() - before;
        println!(
            "flow_stand half_ms={half_ms} bare_us={} connects={connects} tcp_first_us={} tcp_next_us={} udp_first_us={} udp_next_us={} phases_us={phases}",
            bare.as_micros(),
            fmt_us(&tcp_first),
            fmt_us(&tcp_next),
            fmt_us(&udp_first),
            fmt_us(&udp_next),
        );
        let ceiling = bare.saturating_mul(3) + Duration::from_millis(200);
        for (name, samples) in [
            ("tcp_first", &tcp_first),
            ("tcp_next", &tcp_next),
            ("udp_first", &udp_first),
            ("udp_next", &udp_next),
        ] {
            assert_eq!(samples.len(), 2, "{name}");
            assert!(
                samples[1] < ceiling,
                "{name} second exchange {:?} exceeded {ceiling:?} (bare {bare:?})",
                samples[1]
            );
            assert!(
                samples[0] < Duration::from_secs(15),
                "{name} first exchange {:?}",
                samples[0]
            );
        }
        assert_eq!(
            connects, partitions,
            "later flows reuse the established carrier, saw {connects}"
        );
        if half_ms == 25 {
            let budget = bare.saturating_mul(3) + Duration::from_millis(40);
            for (name, samples) in [
                ("tcp_next", &tcp_next),
                ("udp_first", &udp_first),
                ("udp_next", &udp_next),
            ] {
                // Datagram mode keeps UDP separate from TCP. Its first flow
                // establishes that carrier; only later UDP flows are reused.
                if name == "udp_first" && cfg!(feature = "udp-quic-datagram") {
                    continue;
                }
                assert!(
                    samples[0] < budget,
                    "{name} first exchange {:?} exceeded {budget:?} (bare {bare:?})",
                    samples[0]
                );
            }
        }
    }
}

#[cfg(not(target_os = "android"))]
#[path = "connect_latency_tests.rs"]
mod connect_latency;
