//! Exact protocol bytes prevent project banners from reaching applications.
use super::*;
use tokio::{
    net::TcpListener,
    time::{timeout, Duration},
};

#[tokio::test]
async fn replies_contain_only_standard_socks_fields() {
    timeout(Duration::from_secs(2), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        send_success(&mut server, "127.0.0.1:43210".parse().unwrap())
            .await
            .unwrap();
        send_general_failure(&mut server).await.unwrap();
        send_not_allowed(&mut server).await.unwrap();
        send_host_unreachable(&mut server).await.unwrap();
        send_command_not_supported(&mut server).await.unwrap();
        drop(server);
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.unwrap();
        let mut expected = vec![5, 0, 0, 1, 127, 0, 0, 1, 0xa8, 0xca];
        for code in [1, 2, 4, 7] {
            expected.extend_from_slice(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]);
        }
        assert_eq!(wire, expected);
    })
    .await
    .expect("SOCKS replies must complete");
}

#[tokio::test]
async fn ipv6_success_contains_only_address_and_port() {
    timeout(Duration::from_secs(2), async {
        // IPv6 reply encoding does not require an IPv6-capable test host.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        send_success(&mut server, "[::1]:43210".parse().unwrap())
            .await
            .unwrap();
        drop(server);
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.unwrap();
        let mut expected = vec![5, 0, 0, 4];
        expected.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        expected.extend_from_slice(&43210u16.to_be_bytes());
        assert_eq!(wire, expected);
    })
    .await
    .expect("IPv6 SOCKS reply must complete");
}
