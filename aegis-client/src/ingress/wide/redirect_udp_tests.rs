use super::*;

#[tokio::test]
async fn direct_wide_udp_refuses_listener_destination_even_when_capture_port_matches() {
    let mut settings = WideIngressSettings {
        listen: "127.0.0.1:0".parse().unwrap(),
        capture_dns: true,
        ..Default::default()
    };
    let owner = bind_linux_udp_dns_socket_v4(&settings).unwrap();
    settings.listen = owner.get_ref().local_addr().unwrap();
    settings.dns_port = settings.listen.port();
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sender.send_to(b"direct", settings.listen).await.unwrap();
    let error = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        accept_dns_udp_intent(&owner, &settings, false),
    )
    .await
    .unwrap()
    .err()
    .expect("direct UDP must not create a tunnel intent");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(error
        .to_string()
        .contains("original destination is the listener"));
}
