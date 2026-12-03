use aegis_client::vm_runtime::{
    connectivity::Observations,
    lifecycle::{Network, Watch},
    order_for,
};
use aegis_core::TunnelTransportFamily::*;
use aegis_vm_detect::{assess, Adapter, Facts};
use std::time::{Duration, Instant};

#[test]
fn json_vm_assessment_keeps_stderr_empty_without_loading_identity() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_aegis-client"))
        .args(["--json", "vm-assess"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["schema"], "aegis_vm_assessment_v1");
}

#[test]
fn every_guest_preserves_admitted_tcp_order_before_udp_and_before_budget() {
    for vm in [
        "VirtualBox",
        "VMware",
        "QEMU",
        "Hyper-V",
        "Parallels",
        "UTM",
    ] {
        let vm = assess(Facts {
            product_name: Some(vm.into()),
            ..Facts::default()
        });
        let mut order = vec![MasqueDerived, HttpsWs, GrpcStream];
        order_for(&vm, &mut order);
        assert_eq!(order, [HttpsWs, GrpcStream, MasqueDerived]);
        order.truncate(1);
        assert_eq!(order, [HttpsWs]);
        let mut udp_only = vec![MasqueDerived];
        order_for(&vm, &mut udp_only);
        assert_eq!(udp_only, [MasqueDerived]); // never invent a TCP permission
        let mut datagrams = vec![MasqueDerived, GrpcDatagram];
        order_for(&vm, &mut datagrams);
        assert_eq!(datagrams, [GrpcDatagram, MasqueDerived]);
    }
    let mut order = vec![MasqueDerived, HttpsWs, GrpcStream];
    order_for(&assess(Facts::default()), &mut order);
    assert_eq!(order, [MasqueDerived, HttpsWs, GrpcStream]);
}

#[test]
fn only_actual_peer_timeout_cools_down_and_it_expires() {
    let a = "192.0.2.1:443".parse().unwrap();
    let b = "192.0.2.2:443".parse().unwrap();
    let now = Instant::now();
    let mut observations = Observations::default();
    observations.record(a, Some(1500), "handshake_timeout", now);
    assert!(observations.cooling_down(a, now + Duration::from_secs(29)));
    assert!(!observations.cooling_down(b, now));
    observations.record(a, Some(1400), "not_probed_tcp_path", now);
    assert!(observations.cooling_down(a, now));
    assert!(!observations.cooling_down(a, now + Duration::from_secs(30)));
    for status in [
        "authenticated_quic_handshake",
        "handshake_failed_udp_unknown",
    ] {
        observations.record(a, None, status, now);
        assert!(!observations.cooling_down(a, now));
    }
}

fn network() -> Network {
    Network {
        ipv4_routes: "enp0s3 default via 10.0.2.2".into(),
        ipv6_routes: String::new(),
        addresses: vec![("enp0s3".into(), "10.0.2.15".parse().unwrap())],
        links: vec![("enp0s3".into(), "2".into(), "1500".into(), "up".into())],
    }
}

#[test]
fn resume_and_changed_gateway_mtu_or_nic_require_new_admission() {
    let tick = Duration::from_secs(2);
    let mut watch = Watch::new(network());
    for _ in 0..10 {
        assert_eq!(watch.changed(network(), tick, tick), None);
    }
    for field in 0..5 {
        let mut new = network();
        match field {
            0 => new.ipv4_routes = "enp0s3 default via 192.168.1.1".into(),
            1 => new.links[0].1 = "3".into(),
            2 => new.links[0].2 = "1400".into(),
            3 => new.links[0].3 = "down".into(),
            _ => new.addresses[0].1 = "10.0.2.16".parse().unwrap(),
        }
        assert_eq!(watch.changed(new, tick, tick), Some("guest_uplink_changed"));
    }
    for (wall, mono) in [(300, 2), (300, 300), (2, 300)] {
        assert_eq!(
            watch.changed(
                network(),
                Duration::from_secs(wall),
                Duration::from_secs(mono)
            ),
            Some("guest_resumed_or_clock_changed")
        );
    }
}

#[test]
fn host_only_guest_does_not_invent_external_connectivity() {
    let vm = assess(Facts {
        product_name: Some("VirtualBox".into()),
        adapters: vec![Adapter {
            name: "enp0s8".into(),
            ipv4: vec!["192.168.56.5".parse().unwrap()],
            ..Adapter::default()
        }],
        ..Facts::default()
    });
    assert_eq!(vm.nat_risk, "unknown");
    assert_eq!(vm.outer_udp, "unverified_offline");
    assert_eq!(vm.tunnel_mtu, 1280);
}

#[cfg(target_os = "linux")]
#[test]
fn kernel_path_mtu_probe_sends_no_udp_payload() {
    use aegis_client::vm_runtime::connectivity::path_mtu;
    use std::{net::UdpSocket, os::fd::AsRawFd};
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    sink.set_nonblocking(true).unwrap();
    let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
    probe.connect(sink.local_addr().unwrap()).unwrap();
    assert!(path_mtu(probe.as_raw_fd(), false).unwrap() >= 1280);
    assert_eq!(
        sink.recv(&mut [0u8; 1]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(path_mtu(-1, false), None);
}

#[test]
fn signed_quic_channel_cannot_hide_behind_the_grpc_family() {
    use aegis_core::carrier_program::CarrierChannel::*;
    let vm = assess(Facts {
        product_name: Some("VirtualBox".into()),
        ..Facts::default()
    });
    // The carrier id stays attached to its ticket after reordering.
    let mut attempts = vec![
        (7, Some(MasqueQuic)),
        (4, Some(HttpsWs)),
        (2, Some(DirectH2)),
    ];
    aegis_client::vm_runtime::order_attempts_for(&vm, &mut attempts, |(_, channel)| {
        (*channel, false)
    });
    assert_eq!(
        attempts,
        [
            (4, Some(HttpsWs)),
            (2, Some(DirectH2)),
            (7, Some(MasqueQuic))
        ]
    );
}

#[tokio::test]
async fn real_silent_udp_peer_records_a_bounded_handshake_timeout() {
    use aegis_client::vm_runtime::connectivity::{handshake, snapshot};
    use std::{net::UdpSocket, sync::Arc};
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer = sink.local_addr().unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.cert.der().clone()).unwrap();
    let roots = Arc::new(roots);
    endpoint.set_default_client_config(quinn::ClientConfig::with_root_certificates(roots).unwrap());
    let connecting = endpoint.connect(peer, "localhost").unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
    let error = handshake(peer, deadline, connecting).await.unwrap_err();
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::TimedOut
    );
    assert!(snapshot()
        .iter()
        .any(|row| row.peer == peer && row.outer_udp == "handshake_timeout"));
    endpoint.close(0u32.into(), b"fixture complete");
}

#[test]
fn hypervisor_plain_dns_tcp_and_udp_use_configured_remote_upstream() {
    use aegis_client::vm_runtime::dns::target_for;
    let vm = assess(Facts {
        product_name: Some("VirtualBox".into()),
        ..Facts::default()
    });
    let upstream = "192.0.2.53:5353".parse().unwrap();
    for resolver in [
        "10.0.2.3",
        "192.168.56.1",
        "172.16.0.1",
        "fe80::1",
        "fd00::53",
    ] {
        assert_eq!(target_for(&vm, resolver, 53, upstream), Some(upstream));
        assert_eq!(target_for(&vm, resolver, 853, upstream), None);
        assert_eq!(
            target_for(&assess(Facts::default()), resolver, 53, upstream),
            None
        );
    }
    for unchanged in ["127.0.0.53", "::1", "192.0.2.53", "resolver.example"] {
        assert_eq!(target_for(&vm, unchanged, 53, upstream), None);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn guest_outer_tcp_mss_bounds_both_directions_before_syn() {
    use aegis_client::vm_runtime::tcp::{connect_for, GUEST_MSS};
    use std::os::fd::AsRawFd;
    let vm = assess(Facts {
        product_name: Some("VirtualBox".into()),
        ..Facts::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = connect_for(&vm, listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    for stream in [client, server] {
        let mut mss: libc::c_int = 0;
        let mut len = std::mem::size_of_val(&mss) as libc::socklen_t;
        // SAFETY: borrowed live fd and initialized output buffers.
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_MAXSEG,
                (&mut mss as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        assert_eq!(result, 0);
        assert!(mss > 0 && mss <= GUEST_MSS, "negotiated MSS {mss}");
    }
}
