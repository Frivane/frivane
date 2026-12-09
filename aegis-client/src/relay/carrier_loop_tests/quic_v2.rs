//! Product loop: the network drops v1 Initials but passes v2 to the same server.
use super::*;

struct VersionGate {
    address: SocketAddr,
    v1: Arc<AtomicUsize>,
    v2: Arc<AtomicUsize>,
    _task: Owned,
}
impl VersionGate {
    async fn start(upstream: SocketAddr) -> (FaultProxy, Self) {
        let (tcp, socket) = loop {
            let tcp = FaultProxy::start(upstream).await;
            if let Ok(socket) = UdpSocket::bind(tcp.address()).await {
                break (tcp, socket);
            }
        };
        let address = socket.local_addr().unwrap();
        let (v1, v2) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (one, two) = (v1.clone(), v2.clone());
        let task = Owned(tokio::spawn(async move {
            let mut buffer = vec![0; 65535];
            let mut client = None;
            loop {
                let Ok((length, from)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                if from == upstream {
                    if let Some(client) = client {
                        let _ = socket.send_to(&buffer[..length], client).await;
                    }
                    continue;
                }
                if length >= 5 && buffer[0] & 0x80 != 0 {
                    let version = u32::from_be_bytes(buffer[1..5].try_into().unwrap());
                    if version == 1 {
                        one.fetch_add(1, Ordering::SeqCst);
                        continue;
                    }
                    if version == 0x6b33_43cf {
                        two.fetch_add(1, Ordering::SeqCst);
                    }
                }
                client = Some(from);
                let _ = socket.send_to(&buffer[..length], upstream).await;
            }
        }));
        (
            tcp,
            Self {
                address,
                v1,
                v2,
                _task: task,
            },
        )
    }
}

fn policy(fixture: &IdentityFixture, address: SocketAddr, enabled: bool) -> RelaySettings {
    let mut relay = client(fixture, Some(failover()));
    relay.server = address.to_string();
    relay.endpoints = vec![endpoint(address), endpoint(address)];
    relay.carrier_program = Some(CarrierProgramSettings {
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
    relay.quic_v2.enabled = enabled;
    if enabled {
        relay.quic_v2_runtime = Some(Arc::new(
            aegis_core::quic_v2_policy::Admission::from_authenticated_profile(&relay),
        ));
    }
    relay
}

#[tokio::test]
async fn quic_v2_brain_probe_then_remember_without_replaying_h2_target() {
    probe_then_remember(RelayTlsBackend::Rustls).await;
}

#[cfg(feature = "chrome-like-quic")]
#[tokio::test]
async fn quic_v2_brain_chrome_provider_probes_then_remembers() {
    probe_then_remember(RelayTlsBackend::ChromeLikeExperimental).await;
}

async fn probe_then_remember(backend: RelayTlsBackend) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let mut config = enrolled_quic_config(&fixture);
    config.transport.quic_v2_fallback = true;
    let (server, _server) = start_server(config).await;
    let (tcp, gate) = VersionGate::start(server).await;
    let mut relay = policy(&fixture, gate.address, true);
    relay.tls_backend = backend;
    let key = NetworkKey::from_bytes([61; 16]);
    set_test_network(&relay, key);
    tcp_round_trip(&relay, b"first v1 timeout and H2 control").await;
    assert!(gate.v1.load(Ordering::SeqCst) > 0);
    assert_eq!(gate.v2.load(Ordering::SeqCst), 0, "threshold is two");
    tokio::time::sleep(Duration::from_millis(COOLDOWN_MS + 100)).await;
    tcp_round_trip(&relay, b"second timeout then one authenticated probe").await;
    assert!(
        gate.v2.load(Ordering::SeqCst) > 0,
        "H2 did not trigger a v2 probe"
    );
    let tcp_before = tcp.forwarded();
    let v2_before = gate.v2.load(Ordering::SeqCst);
    tcp_round_trip(&relay, b"remembered v2 application traffic").await;
    assert!(gate.v2.load(Ordering::SeqCst) > v2_before);
    assert_eq!(tcp.forwarded(), tcp_before, "remembered v2 fell back to H2");
    set_test_network(&relay, NetworkKey::from_bytes([62; 16]));
    let v2_before = gate.v2.load(Ordering::SeqCst);
    tcp_round_trip(&relay, b"a new network starts with v1").await;
    assert_eq!(gate.v2.load(Ordering::SeqCst), v2_before);
}

#[tokio::test]
async fn quic_v2_brain_default_off_keeps_only_v1_even_when_server_allows_v2() {
    let fixture = IdentityFixture::new().unwrap();
    let mut config = enrolled_quic_config(&fixture);
    config.transport.quic_v2_fallback = true;
    let (server, _server) = start_server(config).await;
    let (_tcp, gate) = VersionGate::start(server).await;
    let relay = policy(&fixture, gate.address, false);
    set_test_network(&relay, NetworkKey::from_bytes([63; 16]));
    tcp_round_trip(&relay, b"default first").await;
    tokio::time::sleep(Duration::from_millis(COOLDOWN_MS + 100)).await;
    tcp_round_trip(&relay, b"default second").await;
    assert!(gate.v1.load(Ordering::SeqCst) > 0);
    assert_eq!(gate.v2.load(Ordering::SeqCst), 0);
}
