//! UDP ASSOCIATE relay socket address (audit F48): the socket listens on the
//! local address of the accepted TCP control connection, not the wildcard.

use super::*;
use std::net::{IpAddr, Ipv4Addr};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::time::{timeout, Duration};

#[tokio::test]
async fn udp_associate_relay_socket_binds_the_control_local_address() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (control, peer) = listener.accept().await.unwrap();
        let control_local = control.local_addr().unwrap();
        let ingress = IngressSessionIntent {
            kind: IngressKind::Socks5Fallback,
            peer,
            transport: IngressTransport::UdpAssociate(super::super::UdpAssociateIntent {
                control: UdpSessionControl::SocksControl(control),
                client_ip: peer.ip(),
                declared_source: Default::default(),
                response: IngressResponse::Socks5,
            }),
        };
        let session = DefaultSessionBroker::default()
            .normalize(ingress)
            .await
            .expect("normalize UDP ASSOCIATE");
        let BrokeredSession::UdpAssociate(session) = session else {
            panic!("expected a UDP association");
        };
        let bound = session.udp_socket.local_addr().unwrap();
        assert_eq!(
            bound.ip(),
            control_local.ip(),
            "relay socket must listen on the control connection's local address"
        );
        assert_ne!(bound.port(), 0);
        // BND.ADDR/BND.PORT in the reply name that exact socket.
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..4], &[5, 0, 0, 1]);
        assert_eq!(&reply[4..8], &Ipv4Addr::LOCALHOST.octets());
        assert_eq!(u16::from_be_bytes([reply[8], reply[9]]), bound.port());
    })
    .await
    .expect("bounded broker fixture");
}

// The tests below use the bind helper introduced with the repair.

#[tokio::test]
async fn f48_unusable_control_address_refuses_instead_of_widening_bind() {
    // A documentation address is not configured on the test host, so binding
    // it fails; setup must not fall back to all local interfaces.
    let control_local: SocketAddr = "192.0.2.1:1080".parse().unwrap();
    let result =
        bind_udp_associate_socket(Some(Ok(control_local)), IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
    assert!(
        result.is_err(),
        "failed control bind must not create a wildcard socket"
    );
}

#[tokio::test]
async fn f48_unreadable_and_unspecified_control_addresses_refuse() {
    let unreadable = io::Error::new(io::ErrorKind::NotConnected, "no local address");
    let result = bind_udp_associate_socket(Some(Err(unreadable)), "::1".parse().unwrap()).await;
    assert!(matches!(result, Err((_, ref error)) if error.kind() == io::ErrorKind::NotConnected));
    for local in ["0.0.0.0:1080", "[::]:1080"] {
        let result = bind_udp_associate_socket(
            Some(Ok(local.parse().unwrap())),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
        .await;
        assert!(
            matches!(result, Err((_, ref error)) if error.kind() == io::ErrorKind::AddrNotAvailable)
        );
    }
}

#[tokio::test]
async fn f48_detached_association_keeps_its_explicit_wildcard_scope() {
    let (socket, bind) = bind_udp_associate_socket(None, IpAddr::V4(Ipv4Addr::LOCALHOST))
        .await
        .expect("detached association");
    assert_eq!(bind, UdpAssociateBind::WildcardWithoutControl);
    assert!(socket.local_addr().unwrap().ip().is_unspecified());
}

#[tokio::test]
async fn usable_control_address_is_bound_exactly() {
    let (socket, bind) = bind_udp_associate_socket(
        Some(Ok("127.0.0.1:1080".parse().unwrap())),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    )
    .await
    .expect("control bind");
    assert_eq!(bind, UdpAssociateBind::ControlLocal);
    assert_eq!(
        socket.local_addr().unwrap().ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
}

#[test]
fn control_bind_address_uses_the_client_family() {
    let mapped: SocketAddr = "[::ffff:127.0.0.1]:1080".parse().unwrap();
    assert_eq!(
        udp_associate_control_bind(mapped),
        Some("127.0.0.1:0".parse().unwrap()),
        "an IPv4 client of a dual-stack listener gets an IPv4 relay socket"
    );
    assert_eq!(
        udp_associate_control_bind("[::1]:1080".parse().unwrap()),
        Some("[::1]:0".parse().unwrap())
    );
    let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
        "fe80::1".parse().unwrap(),
        1080,
        0,
        7,
    ));
    match udp_associate_control_bind(scoped) {
        Some(SocketAddr::V6(bind)) => {
            assert_eq!(bind.scope_id(), 7);
            assert_eq!(bind.port(), 0);
        }
        other => panic!("link-local scope lost: {other:?}"),
    }
    assert_eq!(
        udp_associate_control_bind("0.0.0.0:1080".parse().unwrap()),
        None
    );
    assert_eq!(
        udp_associate_control_bind("[::]:1080".parse().unwrap()),
        None
    );
}
