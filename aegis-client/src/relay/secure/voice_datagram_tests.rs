//! Real enrolled client/server over loopback loss channels; no fleet or root.
use super::*;
use crate::carrier::local_auth_tests::{toml_path, IdentityFixture, Tasks};
use std::{sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
};

struct Lab {
    settings: RelaySettings,
    target: std::net::SocketAddr,
    quic: std::net::SocketAddr,
    tcp: std::net::SocketAddr,
    stop: oneshot::Sender<()>,
    server: tokio::task::JoinHandle<anyhow::Result<()>>,
    _identity: IdentityFixture,
    tasks: Tasks,
}
impl Lab {
    async fn new() -> Self {
        Self::with_registry(false).await
    }

    async fn with_registry(registered: bool) -> Self {
        Self::configured(registered, |_| {}).await
    }

    async fn configured(
        registered: bool,
        configure: impl FnOnce(&mut aegis_server::config::ServerConfig),
    ) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let identity = IdentityFixture::new().unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = udp.local_addr().unwrap();
        let mut tasks = Tasks::default();
        tasks.0.spawn(async move {
            let mut buffer = [0; 65535];
            loop {
                let (n, from) = udp.recv_from(&mut buffer).await?;
                udp.send_to(&buffer[..n], from).await?;
            }
        });
        let config = format!(
            "listen='127.0.0.1:0'\ncert={}\nkey={}\nfallback='close'\n[target_policy]\nprofile='full_vpn_egress'\nallow_local_network=true\n[rate_limit]\nenabled=false\n[transport]\nsecure_quic_authority='device.aegis.invalid:443'\n[transport.inner_tls]\ncert={}\nkey={}\nclient_ca={}\nallowed_client_sha256=['{}']\n",
            toml_path(&identity.outer_ca), toml_path(&identity.outer_key),
            toml_path(&identity.directory.path().join("inner.test.pem")),
            toml_path(&identity.directory.path().join("inner.test.key")),
            toml_path(&identity.directory.path().join("inner-ca.pem")), identity.client_digest);
        let mut cfg: aegis_server::config::ServerConfig = toml::from_str(&config).unwrap();
        if registered {
            use secure_channel::registry::{
                publish_snapshot, unix_now, DeviceRecord, DeviceRegistry,
            };
            let now = unix_now().unwrap();
            let registry = DeviceRegistry {
                devices: vec![DeviceRecord {
                    device_id: "voice-device".into(),
                    certificate_sha256: identity.client_digest.clone(),
                    not_after_unix_secs: now + 3600,
                    revoked: false,
                }],
                ..DeviceRegistry::new(now, 900).unwrap()
            };
            let path = identity.directory.path().join("devices.json");
            publish_snapshot(&path, &registry).unwrap();
            let inner = cfg.transport.inner_tls.as_mut().unwrap();
            inner.allowed_client_sha256.clear();
            inner.device_registry = Some(path);
        }
        configure(&mut cfg);
        cfg.validate_auth_tokens().unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let quic = socket.local_addr().unwrap();
        cfg.transport.quic_listen = Some(quic.to_string());
        let (ready, readiness) = oneshot::channel();
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(aegis_server::run_server_with_udp_socket_and_shutdown(
            cfg,
            socket,
            ready,
            async move {
                let _ = stopped.await;
            },
        ));
        let tcp = tokio::time::timeout(Duration::from_secs(8), readiness)
            .await
            .unwrap()
            .unwrap();
        let settings = RelaySettings {
            server: quic.to_string(),
            server_name: "site.test".into(),
            auth_token: String::new(),
            ca_cert: Some(identity.outer_ca.clone()),
            inner_tls: Some(identity.client.clone()),
            connect_timeout_ms: 5000,
            transport_priority: vec![aegis_core::TunnelTransportFamily::GrpcStream],
            udp_transport_priority: Some(vec![aegis_core::TunnelTransportFamily::GrpcDatagram]),
            ..Default::default()
        };
        Self {
            settings,
            target,
            quic,
            tcp,
            stop,
            server,
            _identity: identity,
            tasks,
        }
    }
    async fn finish(self) {
        let _ = self.stop.send(());
        tokio::time::timeout(Duration::from_secs(8), self.server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

/// The TCP channel withholds the first post-warmup segment for 250 ms, as
/// retransmission would. The UDP channel drops every fifth post-warmup packet.
async fn channel(lab: &mut Lab, quic: bool, armed: Arc<AtomicBool>) -> std::net::SocketAddr {
    if quic {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = socket.local_addr().unwrap();
        let upstream = lab.quic;
        lab.tasks.0.spawn(async move {
            let mut client = None;
            let mut count = 0;
            let mut buf = [0; 65535];
            loop {
                let (n, from) = socket.recv_from(&mut buf).await?;
                if from == upstream {
                    if armed.load(Ordering::Relaxed) {
                        count += 1;
                        if count % 5 == 0 {
                            continue;
                        }
                    }
                    if let Some(client) = client {
                        socket.send_to(&buf[..n], client).await?;
                    }
                } else {
                    client = Some(from);
                    socket.send_to(&buf[..n], upstream).await?;
                }
            }
        });
        peer
    } else {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();
        let upstream = lab.tcp;
        lab.tasks.0.spawn(async move {
            let (mut client, _) = listener.accept().await?;
            let mut server = TcpStream::connect(upstream).await?;
            let (mut cr, mut cw) = client.split();
            let (mut sr, mut sw) = server.split();
            let up = async { tokio::io::copy(&mut cr, &mut sw).await };
            let down = async {
                let mut held = false;
                let mut bytes = [0; 65535];
                loop {
                    let n = sr.read(&mut bytes).await?;
                    if n == 0 {
                        break;
                    }
                    if !held && armed.load(Ordering::Relaxed) {
                        held = true;
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    cw.write_all(&bytes[..n]).await?;
                }
                io::Result::Ok(())
            };
            tokio::select! { result = up => { result?; }, result = down => { result?; } }
            Ok(())
        });
        peer
    }
}

async fn voice(quic: bool) -> (u64, u64, usize, u64) {
    let mut lab = Lab::new().await;
    let armed = Arc::new(AtomicBool::new(false));
    lab.settings.server = channel(&mut lab, quic, armed.clone()).await.to_string();
    let role = if quic {
        CarrierChannel::MasqueQuic
    } else {
        CarrierChannel::DirectH2
    };
    let (mut inner, driver) = open_with_endpoint(
        &lab.settings,
        lab.target.ip().to_string(),
        lab.target.port(),
        secure_channel::Transport::Udp,
        None,
        Some(role),
    )
    .await
    .unwrap();
    secure_channel::datagram::write(&mut inner, b"warm")
        .await
        .unwrap();
    assert_eq!(
        secure_channel::datagram::read(&mut inner)
            .await
            .unwrap()
            .unwrap(),
        b"warm"
    );
    armed.store(true, Ordering::Relaxed);
    let started = tokio::time::Instant::now();
    let (mut reader, mut writer) = tokio::io::split(inner);
    let sending = async {
        for seq in 0u32..50 {
            let mut bytes = vec![0; 160];
            bytes[..4].copy_from_slice(&seq.to_be_bytes());
            bytes[4..12].copy_from_slice(&(started.elapsed().as_micros() as u64).to_be_bytes());
            secure_channel::datagram::write(&mut writer, &bytes)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let receiving = async {
        let mut delays = Vec::new();
        while let Ok(Ok(Some(bytes))) = tokio::time::timeout(
            Duration::from_millis(400),
            secure_channel::datagram::read(&mut reader),
        )
        .await
        {
            let sent = u64::from_be_bytes(bytes[4..12].try_into().unwrap());
            delays.push((started.elapsed().as_micros() as u64).saturating_sub(sent));
            if delays.len() == 50 {
                break;
            }
        }
        delays
    };
    let (_, mut delays) = tokio::join!(sending, receiving);
    let jitter = delays
        .windows(2)
        .map(|p| p[0].abs_diff(p[1]))
        .max()
        .unwrap_or(0);
    let delivered = delays.len();
    delays.sort_unstable();
    assert!(delivered >= 25, "too few voice packets: {delivered}");
    let p95 = delays[(delivered - 1) * 95 / 100];
    let frames = driver
        .quic
        .as_ref()
        .map_or(0, |conn| conn.stats().frame_tx.datagram);
    println!("voice quic={quic} delivered={delivered}/50 p95_us={p95} jitter_max_us={jitter} datagram_frames={frames}");
    drop((reader, writer, driver));
    lab.finish().await;
    (p95, jitter, delivered, frames)
}

#[tokio::test]
async fn voice_loss_h2_delays_but_quic_datagrams_skip_holes() {
    let h2 = voice(false).await;
    let quic = voice(true).await;
    assert!(
        h2.0 >= 100_000,
        "H2 loss channel must exhibit head-of-line delay: {h2:?}"
    );
    assert!(
        quic.3 >= 50,
        "enrolled UDP still uses reliable STREAM frames: {quic:?}"
    );
    assert!(
        quic.0 < 80_000 && quic.0 < h2.0 / 2,
        "voice latency must not wait for missing packets: {quic:?} vs {h2:?}"
    );
    assert!(
        quic.2 < 50,
        "the deterministic loss must be observable, not retransmitted"
    );
}

#[tokio::test]
#[cfg(feature = "udp-quic-datagram")]
async fn blocked_udp_443_falls_back_to_h2_without_losing_open_tcp() {
    use aegis_core::{
        carrier_program::{CarrierProgramSettings, CarrierRoute},
        RelayEndpointSettings,
    };
    let mut lab = Lab::new().await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    lab.tasks.0.spawn(async move {
        let (mut socket, _) = target.accept().await?;
        let (mut reader, mut writer) = socket.split();
        tokio::io::copy(&mut reader, &mut writer).await?;
        Ok(())
    });
    let mut h2 = lab.settings.clone();
    h2.server = lab.tcp.to_string();
    let (mut tcp, tcp_owner) = open_with_endpoint(
        &h2,
        target_addr.ip().to_string(),
        target_addr.port(),
        secure_channel::Transport::Tcp,
        None,
        Some(CarrierChannel::DirectH2),
    )
    .await
    .unwrap();
    tcp.write_all(b"a").await.unwrap();
    tcp.flush().await.unwrap();
    let mut byte = [0];
    tcp.read_exact(&mut byte).await.unwrap();
    assert_eq!(&byte, b"a");
    let blocked = UdpSocket::bind("127.0.0.1:0").await.unwrap(); // owned, silently discards all Initials
    lab.settings.server = lab.tcp.to_string();
    lab.settings.connect_timeout_ms = 500;
    lab.settings.endpoints = vec![
        RelayEndpointSettings {
            server: lab.tcp.to_string(),
            server_name: "site.test".into(),
            masque_server: None,
            masque_server_name: None,
        },
        RelayEndpointSettings {
            server: blocked.local_addr().unwrap().to_string(),
            server_name: "site.test".into(),
            masque_server: None,
            masque_server_name: None,
        },
    ];
    lab.settings.carrier_program = Some(CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::MasqueQuic,
                endpoint_index: 1,
            },
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
        ],
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
    let reply = tokio::time::timeout(
        Duration::from_secs(12),
        super::super::run_relay_udp_datagram_once(
            &lab.settings,
            crate::socks5::ConnectTarget {
                host: lab.target.ip().to_string(),
                port: lab.target.port(),
            },
            b"dns-and-voice",
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&reply, b"dns-and-voice");
    tcp.write_all(b"b").await.unwrap();
    tcp.flush().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&byte, b"b");
    drop((tcp, tcp_owner, blocked));
    lab.finish().await;
}

#[path = "abandoned_dial_tests.rs"]
mod abandoned;
#[path = "voice_datagram_android_tests.rs"]
mod android;
#[path = "voice_datagram_lifecycle_tests.rs"]
mod lifecycle;
#[path = "voice_datagram_routing_tests.rs"]
mod routing;

#[path = "voice_datagram_large_tests.rs"]
mod large;

#[path = "voice_datagram_admission_tests.rs"]
mod admission;

#[path = "voice_datagram_application_tests.rs"]
mod application;

#[path = "voice_datagram_version_tests.rs"]
mod version;
