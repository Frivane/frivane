#[cfg(test)]
mod gateway_dns_tests {
    use super::*;
    use crate::packet_engine::services::{EngineEvent, EventSink, RelayWork};
    use crate::relay_runtime_types::{ConnectTarget, UdpPacket};
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::{net::TcpStream, sync::mpsc};

    struct Services(bool);
    impl EventSink for Services {
        fn emit(&self, _: &'static str, _: EngineEvent, _: &'static str, _: serde_json::Value) {}
    }
    fn response(request: &[u8]) -> Vec<u8> {
        let mut out = request.to_vec();
        out[2] = 0x81;
        out[3] = 0x80;
        out[7] = 1;
        out.extend_from_slice(&[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        out.extend_from_slice(&[0x20; 16]);
        out
    }
    fn query(kind: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'x', 0];
        q.extend_from_slice(&kind.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }
    impl RelayServices for Services {
        fn dns_ipv4_only(&self, source: IpAddr) -> bool {
            self.0 && source == IpAddr::V4(Ipv4Addr::new(192, 168, 64, 7))
        }
        fn tcp<'a>(
            &'a self,
            mut stream: TcpStream,
            _: &'a RelaySettings,
            _: String,
            _: u16,
        ) -> RelayWork<'a, ()> {
            Box::pin(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let n = stream.read_u16().await?;
                let mut q = vec![0; n as usize];
                stream.read_exact(&mut q).await?;
                let r = response(&q);
                stream.write_u16(r.len() as u16).await?;
                stream.write_all(&r).await?;
                Ok(())
            })
        }
        fn udp_once<'a>(
            &'a self,
            _: &'a RelaySettings,
            _: ConnectTarget,
            q: &'a [u8],
        ) -> RelayWork<'a, Vec<u8>> {
            Box::pin(async move { Ok(response(q)) })
        }
        fn udp_flow<'a>(
            &'a self,
            _: &'a RelaySettings,
            _: &'a str,
            _: u16,
            _: mpsc::Receiver<Vec<u8>>,
            _: mpsc::Sender<UdpPacket>,
        ) -> RelayWork<'a, ()> {
            Box::pin(async { unreachable!("DNS never uses a native or datagram-flow fallback") })
        }
    }
    pub(super) fn dns(enabled: bool) -> Dns {
        Dns {
            services: Arc::new(Services(enabled)),
            map: Arc::new(FakeIpMap::new(FAKE_IP_POOL, FAKE_IP_RECYCLE_IDLE).unwrap()),
            upstream: "192.0.2.53:53".parse().unwrap(),
        }
    }
    fn check(q: &[u8], r: &[u8], suppressed: bool) {
        assert!(aegis_core::dns_response::is_valid_relay_response(q, r));
        assert_eq!(r[3] & 15, 0);
        if suppressed {
            assert_eq!(&r[6..12], &[0; 6]);
        } else {
            assert_eq!(r, response(q));
        }
    }
    #[test]
    fn gateway_followup_dns_udp_is_source_scoped_including_any() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for enabled in [false, true] {
            for source in ["192.168.64.7", "198.19.255.1"] {
                for kind in [28, 255, 16] {
                    let q = query(kind);
                    let r = rt.block_on(dns(enabled).answer(
                        &RelaySettings::default(),
                        &q,
                        source.parse().unwrap(),
                    ));
                    check(&q, &r, enabled && source == "192.168.64.7");
                }
            }
        }
    }
    #[test]
    fn gateway_followup_dns_tcp_is_source_scoped_including_any() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for enabled in [false, true] {
            for source in ["192.168.64.7", "198.19.255.1"] {
                for kind in [28, 255, 16] {
                    let q = query(kind);
                    let (socket, _) = open_relay_bridge(
                        &rt,
                        &Arc::new(RelaySettings::default()),
                        IpEndpoint::new(ANCHOR_V4.into(), 53),
                        Some(source.parse().unwrap()),
                        &dns(enabled),
                    )
                    .unwrap();
                    let r = rt.block_on(async {
                        let mut socket = TcpStream::from_std(socket).unwrap();
                        socket.write_u16(q.len() as u16).await.unwrap();
                        socket.write_all(&q).await.unwrap();
                        let n = tokio::time::timeout(Duration::from_secs(2), socket.read_u16())
                            .await
                            .unwrap()
                            .unwrap();
                        let mut r = vec![0; n as usize];
                        socket.read_exact(&mut r).await.unwrap();
                        r
                    });
                    check(&q, &r, enabled && source == "192.168.64.7");
                }
            }
        }
    }

    /// One RR of `kind` in answer (1), authority (2) or additional (3).
    fn rr_response(kind: u16, rdata: &[u8], section: usize) -> (Vec<u8>, Vec<u8>) {
        let q = query(kind);
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[4 + section * 2 + 1] = 1;
        r.extend_from_slice(&[0xc0, 12]);
        r.extend_from_slice(&kind.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&60u32.to_be_bytes());
        r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        r.extend_from_slice(rdata);
        (q, r)
    }

    fn service_mode(params: &[u8]) -> Vec<u8> {
        let mut rdata = vec![0x00, 0x01, 0x00];
        rdata.extend_from_slice(params);
        rdata
    }

    fn ipv6_hint() -> Vec<u8> {
        let mut param = vec![0x00, 0x06, 0x00, 0x10];
        param.extend_from_slice(&[0x20; 16]);
        param
    }

    #[test]
    fn gateway_followup_ipv4_only_dns_hides_https_and_svcb_ipv6hint() {
        let client = "192.168.64.7".parse().unwrap();
        let mac = "198.19.255.1".parse().unwrap();
        let ipv4_hint = [0x00, 0x04, 0x00, 0x04, 192, 0, 2, 1];
        let nodata = |q: &[u8]| dns_preview::dns_error_response(q, 0);
        for kind in [64u16, 65] {
            for section in [1usize, 2, 3] {
                let (q, r) = rr_response(kind, &service_mode(&ipv6_hint()), section);
                assert_eq!(dns(true).filter_answer(&q, r.clone(), client), nodata(&q));
                assert_eq!(dns(true).filter_answer(&q, r.clone(), mac), r);
                assert_eq!(dns(false).filter_answer(&q, r.clone(), client), r);
            }
            let (q, r) = rr_response(kind, &service_mode(&ipv4_hint), 1);
            assert_eq!(dns(true).filter_answer(&q, r.clone(), client), r);
            // Priority, then a compression pointer to the question name.
            let mut pointed = vec![0x00, 0x01, 0xc0, 0x0c];
            pointed.extend_from_slice(&ipv6_hint());
            let (q, r) = rr_response(kind, &pointed, 1);
            assert_eq!(dns(true).filter_answer(&q, r, client), nodata(&q));
        }
        let mut both = service_mode(&ipv4_hint);
        both.extend_from_slice(&ipv6_hint());
        let (q, r) = rr_response(65, &both, 1);
        assert_eq!(dns(true).filter_answer(&q, r, client), nodata(&q));
        // Key 6 claims 16 bytes and supplies 4: unreadable, so NODATA.
        let truncated = service_mode(&[0x00, 0x06, 0x00, 0x10, 1, 2, 3, 4]);
        let (q, r) = rr_response(65, &truncated, 1);
        assert_eq!(dns(true).filter_answer(&q, r, client), nodata(&q));
        // Alias mode (priority 0, no parameters) has no ipv6hint.
        let (q, r) = rr_response(65, &[0x00, 0x00, 0x00], 1);
        assert_eq!(dns(true).filter_answer(&q, r.clone(), client), r);
    }
}

/// Android's tun DNS: AAAA is answered on the device, so a lookup costs no
/// relay round trip. A is the fake-IP answer either way; other types still
/// reach the signed resolver through the relay.
#[cfg(test)]
mod android_dns_tests {
    use super::*;
    use crate::packet_engine::services::{EngineEvent, EventSink, RelayWork};
    use crate::relay_runtime_types::{ConnectTarget, UdpPacket};
    use std::net::IpAddr;
    use std::sync::atomic::AtomicUsize;
    use tokio::{net::TcpStream, sync::mpsc};

    #[derive(Default)]
    struct Android {
        relayed: AtomicUsize,
    }
    impl EventSink for Android {
        fn emit(&self, _: &'static str, _: EngineEvent, _: &'static str, _: serde_json::Value) {}
    }
    impl RelayServices for Android {
        fn dns_ipv4_only(&self, _: IpAddr) -> bool {
            crate::android_routes::dns_ipv4_only()
        }
        fn tcp<'a>(
            &'a self,
            _: TcpStream,
            _: &'a RelaySettings,
            _: String,
            _: u16,
        ) -> RelayWork<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn udp_once<'a>(
            &'a self,
            _: &'a RelaySettings,
            _: ConnectTarget,
            q: &'a [u8],
        ) -> RelayWork<'a, Vec<u8>> {
            self.relayed.fetch_add(1, Ordering::SeqCst);
            // What the live relay returned: the 127.0.0.1:9 fallback target
            // is refused, and the engine turns that into SERVFAIL.
            Box::pin(
                async move { Err(anyhow::anyhow!("secure relay rejected target {}", q.len())) },
            )
        }
        fn udp_flow<'a>(
            &'a self,
            _: &'a RelaySettings,
            _: &'a str,
            _: u16,
            _: mpsc::Receiver<Vec<u8>>,
            _: mpsc::Sender<UdpPacket>,
        ) -> RelayWork<'a, ()> {
            Box::pin(async { unreachable!("DNS never uses a datagram flow") })
        }
    }
    fn query(kind: u16) -> Vec<u8> {
        let mut q = vec![0x43, 0x21, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        q.extend_from_slice(&kind.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    #[test]
    fn aaaa_is_answered_on_the_device_without_a_relay_session() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let services = Arc::new(Android::default());
        let dns = Dns {
            services: services.clone(),
            map: Arc::new(FakeIpMap::new(FAKE_IP_POOL, FAKE_IP_RECYCLE_IDLE).unwrap()),
            upstream: "198.51.100.53:53".parse().unwrap(),
        };
        let source: IpAddr = "198.19.255.1".parse().unwrap();
        let a = query(1);
        let answer = rt.block_on(dns.answer(&RelaySettings::default(), &a, source));
        assert_eq!(answer[3] & 15, 0, "A must be the local fake-IP answer");
        assert_eq!(u16::from_be_bytes([answer[6], answer[7]]), 1);
        let aaaa = query(28);
        let answer = rt.block_on(dns.answer(&RelaySettings::default(), &aaaa, source));
        assert_eq!(
            services.relayed.load(Ordering::SeqCst),
            0,
            "AAAA opened a relay session"
        );
        assert_eq!(answer[..2], aaaa[..2]);
        assert_eq!(answer[3] & 15, 0, "AAAA must be NODATA, not SERVFAIL");
        assert_eq!(&answer[6..8], &[0, 0], "AAAA must carry no address");
        // Other types still go to the relay; only the AAAA shortcut is new.
        let txt = query(16);
        let answer = rt.block_on(dns.answer(&RelaySettings::default(), &txt, source));
        assert_eq!(services.relayed.load(Ordering::SeqCst), 1);
        assert_eq!(answer[3] & 15, 2);
    }
}

/// One engine pass must send every full segment the pump queued. A single
/// poll sent one, which held a download flow to two segments per pass, about
/// 15 Mbit/s on the lab tun whatever the RTT.
#[cfg(test)]
mod egress_tests {
    use super::*;
    use smoltcp::wire::{IpProtocol, Ipv4Address, Ipv4Packet, TcpPacket};

    fn shuttle(phy: &mut Phy) {
        while let Some(packet) = phy.output.pop_front() {
            phy.input.push_back(packet);
        }
    }

    fn payload_from(packet: &[u8], port: u16) -> usize {
        let Ok(ip) = Ipv4Packet::new_checked(packet) else {
            return 0;
        };
        if ip.next_header() != IpProtocol::Tcp {
            return 0;
        }
        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
            return 0;
        };
        if tcp.src_port() != port {
            return 0;
        }
        tcp.payload().len()
    }

    #[test]
    fn one_pass_sends_every_full_segment_the_pump_queued() {
        let address = IpAddress::Ipv4(Ipv4Address::new(198, 19, 255, 1));
        let mut phy = Phy {
            input: VecDeque::new(),
            output: VecDeque::new(),
            mtu: 1280,
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 11;
        let mut iface = Interface::new(config, &mut phy, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addresses| {
            addresses.push(IpCidr::new(address, 32)).unwrap();
        });
        let mut sockets = SocketSet::new(vec![]);
        let socket = || {
            tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; TCP_SOCK_BUF]),
                tcp::SocketBuffer::new(vec![0u8; TCP_SOCK_BUF]),
            )
        };
        let engine = sockets.add(socket());
        let app = sockets.add(socket());
        sockets.get_mut::<tcp::Socket>(engine).listen(443).unwrap();
        sockets
            .get_mut::<tcp::Socket>(app)
            .connect(iface.context(), (address, 443), 40001)
            .unwrap();
        for _ in 0..16 {
            iface.poll(SmolInstant::now(), &mut phy, &mut sockets);
            shuttle(&mut phy);
        }
        assert_eq!(
            sockets.get::<tcp::Socket>(engine).state(),
            tcp::State::Established
        );
        // What the pump hands one flow in one pass.
        let queued = sockets
            .get_mut::<tcp::Socket>(engine)
            .send_slice(&[0x5a; 8192])
            .unwrap();
        assert_eq!(queued, 8192);
        flush_egress(&mut iface, &mut phy, &mut sockets);
        let sent: usize = phy
            .output
            .iter()
            .map(|packet| payload_from(packet, 443))
            .sum();
        // MSS 1240 at MTU 1280: six full segments. Nagle may hold the 752-byte
        // tail until they are acknowledged.
        assert!(
            sent >= 6 * 1240,
            "one pass sent {sent} of 8192 queued bytes"
        );
    }

    /// All the questions one pass brings to one port, each from an
    /// application port of its own, reach the engine.
    #[test]
    fn one_pass_keeps_every_datagram_of_a_port() {
        let address = IpAddress::Ipv4(Ipv4Address::new(198, 19, 255, 1));
        let mut phy = Phy {
            input: VecDeque::new(),
            output: VecDeque::new(),
            mtu: 1280,
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 11;
        let mut iface = Interface::new(config, &mut phy, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addresses| {
            addresses.push(IpCidr::new(address, 32)).unwrap();
        });
        let mut sockets = SocketSet::new(vec![]);
        let mut ports = HashMap::new();
        ensure_udp_socket(&mut sockets, &mut ports, 53);
        let app: std::net::IpAddr = "198.19.255.10".parse().unwrap();
        for n in 0..PASS_PACKETS as u16 {
            let question = [n.to_be_bytes().as_slice(), &[0x5a; 48]].concat();
            phy.input.extend(
                fragments::udp_packets(app, 41_000 + n, address.into(), 53, &question, 1280)
                    .unwrap(),
            );
        }
        iface.poll(SmolInstant::now(), &mut phy, &mut sockets);
        let socket = sockets.get_mut::<udp::Socket>(ports[&53]);
        for n in 0..PASS_PACKETS as u16 {
            let (question, from) = socket.recv().expect("a question was lost");
            assert_eq!(question[..2], n.to_be_bytes());
            assert_eq!(from.endpoint.port, 41_000 + n);
        }
    }

    #[test]
    fn android_app_flow_idle_exceeds_two_hours() {
        assert_eq!(ANDROID_FLOW_IDLE, std::time::Duration::from_secs(7500));
    }

    #[test]
    fn udp_idle_stays_at_one_minute_with_long_tcp_idle() {
        assert_eq!(ANDROID_UDP_IDLE, std::time::Duration::from_secs(60));
        assert_eq!(udp_idle_budget(ANDROID_FLOW_IDLE), ANDROID_UDP_IDLE);
        assert!(ANDROID_UDP_IDLE < ANDROID_FLOW_IDLE);
    }

    #[test]
    fn a_resolver_slot_expires_in_two_seconds() {
        assert_eq!(RESOLVER_SLOT_IDLE, std::time::Duration::from_secs(2));
        assert!(RESOLVER_SLOT_IDLE < ANDROID_UDP_IDLE);
    }

    #[test]
    fn android_socket_buffers_are_32kib_within_16mib() {
        // 32 KiB stays under the 65_535 window-scale threshold.
        const { assert!(TCP_SOCK_BUF <= 65_535) };
        assert_eq!(TCP_SOCK_BUF, 32 * 1024);
        assert_eq!(tcp_socket_budget(128), 256);
        assert_eq!(tcp_socket_budget(128) * 2 * TCP_SOCK_BUF, 16 * 1024 * 1024);
    }

    #[test]
    fn listener_pool_stops_at_the_socket_budget() {
        let mut sockets = smoltcp::iface::SocketSet::new(vec![]);
        let mut listeners = std::collections::HashMap::new();
        super::ensure_tcp_listeners(&mut sockets, &mut listeners, 443, 1);
        assert_eq!(listeners.get(&443).map(|pool| pool.len()), Some(1));
        super::ensure_tcp_listeners(&mut sockets, &mut listeners, 443, 0);
        assert_eq!(listeners.get(&443).map(|pool| pool.len()), Some(1));
    }
}
