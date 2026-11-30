//! Reserve fixture ports in both native namespaces, without SO_REUSE*.

pub(super) struct BoundSocket {
    socket: std::net::UdpSocket,
    ipv6: std::net::UdpSocket,
}

impl BoundSocket {
    pub(super) fn into_parts(self) -> (std::net::UdpSocket, std::net::UdpSocket) {
        (self.socket, self.ipv6)
    }
}

impl std::ops::Deref for BoundSocket {
    type Target = std::net::UdpSocket;
    fn deref(&self) -> &Self::Target {
        &self.socket
    }
}

pub(super) struct Socket {
    socket: tokio::net::UdpSocket,
    ipv6: std::net::UdpSocket,
}

impl Socket {
    pub(super) fn into_parts(self) -> (tokio::net::UdpSocket, std::net::UdpSocket) {
        (self.socket, self.ipv6)
    }
}

impl std::ops::Deref for Socket {
    type Target = tokio::net::UdpSocket;
    fn deref(&self) -> &Self::Target {
        &self.socket
    }
}

pub(super) fn bind() -> BoundSocket {
    // A dual-stack :0 socket alone is insufficient on Darwin: its allocator
    // can reuse an existing IPv4 egress port. Allocate in IPv4 first, then
    // retain an IPv6-only reservation so later dual-stack clients cannot alias
    // it either. Neither socket is released/rebound after successful setup.
    for _ in 0..32 {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let ipv6 = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None)
            .expect("create IPv6 fixture reservation");
        ipv6.set_only_v6(true).unwrap();
        let address = std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port));
        match ipv6.bind(&address.into()) {
            Ok(()) => {
                socket.set_nonblocking(true).unwrap();
                return BoundSocket {
                    socket,
                    ipv6: ipv6.into(),
                };
            }
            // An unrelated IPv6 socket may already own the IPv4 allocator's
            // candidate. Discard only this unexposed pair, before any traffic.
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("reserve IPv6 fixture namespace: {error}"),
        }
    }
    panic!("no jointly free IPv4/IPv6 fixture port in 32 allocations");
}

pub(super) fn bind_async() -> Socket {
    let (socket, ipv6) = bind().into_parts();
    Socket {
        socket: tokio::net::UdpSocket::from_std(socket).unwrap(),
        ipv6,
    }
}

#[tokio::test]
async fn fixture_does_not_reuse_live_ipv4_egress_ports() {
    for _ in 0..8 {
        let egress: Vec<_> = (0..128)
            .map(|_| {
                let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
                socket.connect("127.0.0.1:443").unwrap();
                socket
            })
            .collect();
        let targets: Vec<_> = (0..128).map(|_| bind()).collect();
        for target in &targets {
            let port = target.local_addr().unwrap().port();
            assert!(
                egress
                    .iter()
                    .all(|socket| socket.local_addr().unwrap().port() != port),
                "a new fixture must not alias an existing IPv4 egress socket"
            );
        }
    }
}

#[tokio::test]
async fn fixture_reserves_both_namespaces_under_ephemeral_quic_allocation() {
    for _ in 0..8 {
        let targets: Vec<_> = (0..128).map(|_| bind()).collect();
        let clients: Vec<_> = (0..128)
            .map(|_| quinn::Endpoint::client("[::]:0".parse().unwrap()).unwrap())
            .collect();
        for target in &targets {
            let port = target.local_addr().unwrap().port();
            assert_ne!(port, 0);
            assert!(clients
                .iter()
                .all(|client| client.local_addr().unwrap().port() != port));
            assert_eq!(
                std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port))
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::AddrInUse,
            );
        }
        drop(clients);
        tokio::task::yield_now().await;
    }
}
