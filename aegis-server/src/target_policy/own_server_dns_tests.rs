use super::*;

#[tokio::test]
async fn dns_alias_to_the_advertised_public_host_is_denied_before_dial() {
    let policy = TargetPolicyConfig {
        blocked_addresses: vec!["8.8.4.4".parse().unwrap()],
        ..Default::default()
    };
    for ip in ["8.8.4.4", "::ffff:8.8.4.4"] {
        let mut resolutions = 0;
        let resolution = resolve_allowed_targets_with_resolver(
            "self-alias.example",
            443,
            &policy,
            Default::default(),
            || {
                resolutions += 1;
                std::future::ready(Ok(vec![SocketAddr::new(ip.parse().unwrap(), 443)]))
            },
        );
        let error = connect_tcp_target_from_resolution(
            "self-alias.example",
            443,
            resolution,
            |_| -> std::future::Ready<io::Result<TcpStream>> {
                panic!("self DNS alias reached the dialer")
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(resolutions, 1);
    }
}

#[tokio::test]
async fn own_server_default_denies_dns_answers_after_one_resolution_before_any_dial() {
    let policy = TargetPolicyConfig {
        profile: TargetPolicyProfile::FullVpnEgress,
        ..Default::default()
    };
    for ip in [
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fd00:ec2::254",
        "fe80::1",
        "::ffff:169.254.169.254",
    ] {
        let mut resolutions = 0;
        let resolution = resolve_allowed_targets_with_resolver(
            "private-target.example",
            443,
            &policy,
            Default::default(),
            || {
                resolutions += 1;
                std::future::ready(Ok(vec![SocketAddr::new(ip.parse().unwrap(), 443)]))
            },
        );
        let error = connect_tcp_target_from_resolution(
            "private-target.example",
            443,
            resolution,
            |_| -> std::future::Ready<io::Result<TcpStream>> {
                panic!("forbidden DNS answer reached dialer")
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(resolutions, 1);
    }
}

#[tokio::test]
async fn system_localhost_dns_is_denied_by_legacy_full_profile_without_opt_in() {
    let policy = TargetPolicyConfig {
        profile: TargetPolicyProfile::FullVpnEgress,
        ..Default::default()
    };
    assert_eq!(
        resolve_allowed_targets("localhost", 443, &policy)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}
