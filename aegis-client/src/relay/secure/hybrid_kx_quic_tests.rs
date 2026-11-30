//! The enrolled Chrome-class QUIC client (aegis-quic-boring) against the
//! relay's real QUIC listener: quinn, `quic_tls_config`, real datagrams.
//!
//! A recording UDP forwarder sits between them. The server's Initial packets
//! are opened with the Initial keys of the client's first Destination
//! Connection ID (RFC 9001 §5.2), so the key_share group is read from the
//! ServerHello bytes the relay put on the wire, not from TLS state. The same
//! record shows whether quinn's anti-amplification limit (3x the bytes
//! received before the client's first Handshake packet) held back any of the
//! server's first flight. TCP and UDP then cross the enrolled carrier.

use super::*;
use aegis_quic_boring::crypto::initial::server_initial;
use aegis_quic_boring::crypto::keys::{AeadPacketKey, QuicHeaderKey};
use aegis_quic_boring::crypto::suite::Suite;
use aegis_quic_boring::fingerprint::initial_packet::{CryptoFragment, CryptoStream};
use quinn::crypto::{HeaderKey, PacketKey};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::net::UdpSocket;

struct Datagram {
    at: Instant,
    client: SocketAddr,
    uplink: bool,
    bytes: Vec<u8>,
}

/// UDP forwarder in front of the relay, one upstream socket per client
/// socket, recording every datagram in the order it saw them.
struct RecordingForward {
    address: SocketAddr,
    log: Arc<Mutex<Vec<Datagram>>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for RecordingForward {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl RecordingForward {
    async fn start(upstream: SocketAddr) -> Self {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let address = front.local_addr().unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let (front_task, task_log) = (front.clone(), log.clone());
        let task = tokio::spawn(async move {
            let mut backs: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
            let mut pumps = Vec::new();
            let mut buffer = vec![0u8; 65_535];
            while let Ok((length, client)) = front_task.recv_from(&mut buffer).await {
                let back = match backs.get(&client) {
                    Some(back) => back.clone(),
                    None => {
                        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        back.connect(upstream).await.unwrap();
                        let (reply, front, log) =
                            (back.clone(), front_task.clone(), task_log.clone());
                        pumps.push(tokio::spawn(async move {
                            let mut buffer = vec![0u8; 65_535];
                            while let Ok(length) = reply.recv(&mut buffer).await {
                                log.lock().unwrap().push(Datagram {
                                    at: Instant::now(),
                                    client,
                                    uplink: false,
                                    bytes: buffer[..length].to_vec(),
                                });
                                let _ = front.send_to(&buffer[..length], client).await;
                            }
                        }));
                        backs.insert(client, back.clone());
                        back
                    }
                };
                task_log.lock().unwrap().push(Datagram {
                    at: Instant::now(),
                    client,
                    uplink: true,
                    bytes: buffer[..length].to_vec(),
                });
                let _ = back.send(&buffer[..length]).await;
            }
            for pump in pumps {
                pump.abort();
            }
        });
        Self {
            address,
            log,
            tasks: vec![task],
        }
    }
}

fn varint(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let first = *bytes.get(*at)?;
    let length = 1usize << (first >> 6);
    let raw = bytes.get(*at..*at + length)?;
    *at += length;
    Some(
        raw[1..]
            .iter()
            .fold(u64::from(first & 0x3f), |value, byte| {
                (value << 8) | u64::from(*byte)
            }),
    )
}

fn long_header_type(datagram: &[u8]) -> Option<u8> {
    let first = *datagram.first()?;
    (first & 0xc0 == 0xc0).then_some((first >> 4) & 0x03)
}

/// DCID of a long-header packet.
fn dcid(datagram: &[u8]) -> Option<Vec<u8>> {
    let length = *datagram.get(5)? as usize;
    datagram.get(6..6 + length).map(<[u8]>::to_vec)
}

/// CRYPTO fragments of every server Initial packet coalesced in `datagram`,
/// opened with the server Initial keys of `original_dcid`.
fn server_initial_crypto(datagram: &[u8], original_dcid: &[u8]) -> Vec<CryptoFragment> {
    let keys = server_initial(original_dcid);
    let mut fragments = Vec::new();
    let mut start = 0;
    while long_header_type(&datagram[start..]) == Some(0) {
        let packet = &datagram[start..];
        let mut at = 5;
        at += 1 + packet[at] as usize; // DCID
        at += 1 + packet[at] as usize; // SCID
        let token = varint(packet, &mut at).unwrap() as usize;
        at += token;
        let length = varint(packet, &mut at).unwrap() as usize;
        let pn_offset = at;
        let end = pn_offset + length;
        let mut bytes = packet[..end].to_vec();
        QuicHeaderKey::new(Suite::Aes128Gcm, &keys.hp).decrypt(pn_offset, &mut bytes);
        let pn_length = usize::from(bytes[0] & 0x03) + 1;
        let number = bytes[pn_offset..pn_offset + pn_length]
            .iter()
            .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
        let header = bytes[..pn_offset + pn_length].to_vec();
        let mut payload = bytes::BytesMut::from(&bytes[pn_offset + pn_length..]);
        AeadPacketKey::new(Suite::Aes128Gcm, &keys.key, keys.iv)
            .decrypt(number, &header, &mut payload)
            .expect("server Initial opens with the client's first DCID");
        let mut at = 0;
        while at < payload.len() {
            let frame = payload[at];
            at += 1;
            match frame {
                0x00 | 0x01 => {}
                0x02 | 0x03 => {
                    let _largest = varint(&payload, &mut at).unwrap();
                    let _delay = varint(&payload, &mut at).unwrap();
                    let ranges = varint(&payload, &mut at).unwrap();
                    let _first = varint(&payload, &mut at).unwrap();
                    for _ in 0..ranges * 2 {
                        varint(&payload, &mut at).unwrap();
                    }
                    if frame == 0x03 {
                        for _ in 0..3 {
                            varint(&payload, &mut at).unwrap();
                        }
                    }
                }
                0x06 => {
                    let offset = varint(&payload, &mut at).unwrap() as usize;
                    let length = varint(&payload, &mut at).unwrap() as usize;
                    fragments.push(CryptoFragment {
                        offset,
                        data: payload[at..at + length].to_vec(),
                    });
                    at += length;
                }
                other => panic!("unexpected frame {other:#x} in a server Initial"),
            }
        }
        start += end;
    }
    fragments
}

/// (selected group, server key_share length, ServerHello message length).
fn server_hello_key_share(hello: &[u8]) -> (u16, usize, usize) {
    assert_eq!(hello[0], 2, "ServerHello");
    let mut at = 4 + 2 + 32;
    at += 1 + hello[at] as usize; // legacy_session_id_echo
    at += 2 + 1; // cipher_suite, legacy_compression_method
    let end = at + 2 + usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
    at += 2;
    while at < end {
        let kind = u16::from_be_bytes([hello[at], hello[at + 1]]);
        let length = usize::from(u16::from_be_bytes([hello[at + 2], hello[at + 3]]));
        let body = &hello[at + 4..at + 4 + length];
        if kind == 0x0033 {
            let group = u16::from_be_bytes([body[0], body[1]]);
            let share = usize::from(u16::from_be_bytes([body[2], body[3]]));
            assert_eq!(share + 4, body.len());
            return (group, share, hello.len());
        }
        at += 4 + length;
    }
    panic!("ServerHello without key_share");
}

/// One QUIC connection as the forwarder saw it.
struct FirstFlight {
    group: u16,
    share: usize,
    server_hello: usize,
    retries: usize,
    client_initial_datagrams: usize,
    client_initial_bytes: usize,
    server_bytes_before_validation: usize,
    largest_server_datagram: usize,
    amplification_slack: isize,
    handshake_us: u128,
}

/// The relay answers a client Initial without a token with a Retry, so the
/// handshake that counts is the one after the last Retry: its server Initial
/// keys come from the DCID of the client's Initial that carries the token.
/// That token already validates the client's address, so the 3x budget is
/// computed here as if it still applied, which is the stricter reading.
fn first_flight(log: &[Datagram]) -> FirstFlight {
    let first = log.iter().find(|d| d.uplink).expect("a client datagram");
    let client = first.client;
    let mut stream = CryptoStream::new();
    let mut current_dcid = None;
    let mut retries = 0;
    let (mut received, mut sent, mut largest, mut slack) = (0usize, 0usize, 0usize, isize::MAX);
    let mut client_initial = (0usize, 0usize);
    let mut validated = false;
    let mut server_spoke = false;
    let mut one_rtt_at = None;
    for datagram in log.iter().filter(|d| d.client == client) {
        let kind = long_header_type(&datagram.bytes);
        if datagram.uplink {
            match kind {
                Some(0) => current_dcid = dcid(&datagram.bytes),
                Some(2) => validated = true,
                None if one_rtt_at.is_none() => one_rtt_at = Some(datagram.at),
                _ => {}
            }
            if !server_spoke {
                client_initial.0 += 1;
                client_initial.1 += datagram.bytes.len();
            }
            if !validated {
                received += datagram.bytes.len();
            }
            continue;
        }
        if kind == Some(3) {
            retries += 1;
            stream = CryptoStream::new();
            (received, sent, largest, slack) = (0, 0, 0, isize::MAX);
            client_initial = (0, 0);
            server_spoke = false;
            continue;
        }
        server_spoke = true;
        let original = current_dcid.as_deref().expect("client Initial first");
        for fragment in server_initial_crypto(&datagram.bytes, original) {
            stream.push(&fragment);
        }
        if !validated {
            sent += datagram.bytes.len();
            largest = largest.max(datagram.bytes.len());
            slack = slack.min(3 * received as isize - sent as isize);
        }
    }
    let hello = stream
        .complete_message()
        .expect("whole ServerHello in Initial packets");
    let (group, share, server_hello) = server_hello_key_share(hello);
    FirstFlight {
        group,
        share,
        server_hello,
        retries,
        client_initial_datagrams: client_initial.0,
        client_initial_bytes: client_initial.1,
        server_bytes_before_validation: sent,
        largest_server_datagram: largest,
        amplification_slack: slack,
        handshake_us: one_rtt_at
            .expect("client 1-RTT packet")
            .duration_since(first.at)
            .as_micros(),
    }
}

/// Chrome-class enrolled QUIC (aegis-quic-boring, Chrome 157 groups and key
/// shares) against the relay's quinn listener: the ServerHello on the wire
/// selects X25519MLKEM768 with its 1120-byte share, the server's first flight
/// fits the 3x anti-amplification budget with a datagram to spare (no extra
/// round trip), and TCP and UDP cross the enrolled carrier.
#[tokio::test]
async fn chrome_enrolled_quic_gets_x25519mlkem768_from_the_relay_through_quinn() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    use crate::carrier::local_auth_tests::{toml_path, IdentityFixture, Tasks};
    use aegis_core::carrier_program::{CarrierProgramSettings, CarrierRoute};
    use aegis_core::{RelayEndpointSettings, TunnelTransportFamily};
    let fixture = IdentityFixture::new().unwrap();
    let mut targets = Tasks::default();
    let (target, opens) = fixture.target(&mut targets).await.unwrap();
    let config = format!(
        "listen = '127.0.0.1:0'\ncert = {}\nkey = {}\nfallback = 'close'\n[limits]\nread_timeout_ms = 5000\nwrite_timeout_ms = 2000\nshutdown_grace_ms = 2000\n[target_policy]\nprofile = 'full_vpn_egress'\nallow_local_network = true\n[rate_limit]\nenabled = false\n[transport]\nsecure_quic_authority = 'device.aegis.invalid:443'\n[transport.inner_tls]\ncert = {}\nkey = {}\nclient_ca = {}\nallowed_client_sha256 = ['{}']\n",
        toml_path(&fixture.outer_ca),
        toml_path(&fixture.outer_key),
        toml_path(&fixture.directory.path().join("inner.test.pem")),
        toml_path(&fixture.directory.path().join("inner.test.key")),
        toml_path(&fixture.directory.path().join("inner-ca.pem")),
        fixture.client_digest,
    );
    let cfg: aegis_server::config::ServerConfig = toml::from_str(&config).unwrap();
    cfg.validate_auth_tokens().unwrap();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(aegis_server::run_server_with_bound_ready_and_shutdown(
        cfg,
        ready_tx,
        async move {
            let _ = stop_rx.await;
        },
    ));
    let address = tokio::time::timeout(std::time::Duration::from_secs(5), ready_rx)
        .await
        .unwrap()
        .unwrap();
    let forward = RecordingForward::start(address).await;
    let mut relay = aegis_core::RelaySettings {
        server: "127.0.0.1:9".into(),
        server_name: "site.test".into(),
        ..Default::default()
    };
    relay.auth_token.clear();
    relay.ca_cert = Some(fixture.outer_ca.clone());
    relay.tls_backend = aegis_core::RelayTlsBackend::ChromeLikeExperimental;
    relay.transport_priority = vec![TunnelTransportFamily::GrpcStream];
    relay.udp_transport_priority = Some(Vec::new());
    relay.inner_tls = Some(fixture.client.clone());
    relay.endpoints = [relay.server.clone(), forward.address.to_string()]
        .into_iter()
        .map(|server| RelayEndpointSettings {
            server,
            server_name: "site.test".into(),
            masque_server: None,
            masque_server_name: None,
        })
        .collect();
    relay.carrier_program = Some(CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
            CarrierRoute {
                channel: CarrierChannel::MasqueQuic,
                endpoint_index: 1,
            },
        ],
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
    relay.validate_inner_tls_transport().unwrap();
    let selected = aegis_client::relay_endpoint_policy::effective_relay_endpoints(&relay);
    let quic =
        aegis_client::relay_endpoint_policy::relay_settings_for_endpoint(&relay, &selected[1]);

    let (mut stream, driver) = tokio::time::timeout(
        std::time::Duration::from_secs(8),
        super::open_with_endpoint(
            &quic,
            target.ip().to_string(),
            target.port(),
            aegis_core::secure_channel::Transport::Tcp,
            None,
            selected[1].channel,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    stream.write_all(b"local-auth-uplink").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut reply),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(reply, b"local-auth-downlink");
    assert_eq!(opens.load(std::sync::atomic::Ordering::SeqCst), 1);
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 64];
        if let Ok((n, from)) = echo.recv_from(&mut buf).await {
            let _ = echo.send_to(&buf[..n], from).await;
        }
    });
    let (mut udp, udp_driver) = tokio::time::timeout(
        std::time::Duration::from_secs(8),
        super::open_with_endpoint(
            &quic,
            echo_addr.ip().to_string(),
            echo_addr.port(),
            aegis_core::secure_channel::Transport::Udp,
            None,
            selected[1].channel,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    aegis_core::secure_channel::datagram::write(&mut udp, b"quic-udp")
        .await
        .unwrap();
    let udp_reply = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        aegis_core::secure_channel::datagram::read(&mut udp),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(udp_reply, b"quic-udp");

    let flight = first_flight(&forward.log.lock().unwrap());
    eprintln!(
        "enrolled_quic_first_flight group={:#06x} server_share={} server_hello={} \
         retries={} client_initial_datagrams={} client_initial_bytes={} \
         server_bytes_before_validation={} largest_server_datagram={} \
         amplification_slack={} first_client_1rtt_us={}",
        flight.group,
        flight.share,
        flight.server_hello,
        flight.retries,
        flight.client_initial_datagrams,
        flight.client_initial_bytes,
        flight.server_bytes_before_validation,
        flight.largest_server_datagram,
        flight.amplification_slack,
        flight.handshake_us,
    );
    assert_eq!(flight.group, 0x11ec, "ServerHello selects X25519MLKEM768");
    assert_eq!(flight.share, 1088 + 32, "ML-KEM-768 ciphertext + X25519");
    assert!(
        flight.client_initial_datagrams >= 2,
        "the hybrid ClientHello spans two Initial datagrams"
    );
    assert!(
        flight.amplification_slack >= flight.largest_server_datagram as isize,
        "the 3x anti-amplification budget held back part of the first flight"
    );

    drop(udp);
    drop(udp_driver);
    drop(stream);
    drop(driver);
    let _ = stop_tx.send(());
    tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
