use super::*;
use crate::tls::hybrid_kx_tests::{pki, Pki};
use aegis_core::group_devices as group;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use tokio::time::{timeout, Instant};

fn config() -> ServerConfig {
    serde_json::from_value(serde_json::json!({
        "listen": "127.0.0.1:0",
        "cert": "unused",
        "key": "unused",
        "auth_token": hex::encode(Sha256::digest(b"test credential"))
    }))
    .unwrap()
}

#[test]
fn transport_bounds_every_opening_limit() {
    // TransportConfig exposes setters but no getters.
    let actual = format!("{:?}", masque_transport_config(&config()).unwrap());
    for field in [
        "receive_window: 262144",
        "stream_receive_window: 1250000",
        "max_concurrent_bidi_streams: 4",
        "max_concurrent_uni_streams: 4",
        "datagram_receive_buffer_size: Some(1250000)",
        "send_window: 262144",
    ] {
        assert!(
            actual.contains(&format!(", {field},")) || actual.contains(&format!("{{ {field},"))
        );
    }
}

struct Pair {
    server: quinn::Endpoint,
    client: quinn::Endpoint,
    roots: rustls::RootCertStore,
}

type Identity = (CertificateDer<'static>, PrivateKeyDer<'static>);

impl Pair {
    fn new(cfg: &ServerConfig, keys: &TunnelAuthKeyring, pki: &Pki) -> Self {
        let crypto = quic_tls_config_with(
            pki.relay_chain.clone(),
            pki.relay_key_der(),
            cfg.transport.inner_tls.as_ref(),
            keys.inner_tls
                .as_ref()
                .and_then(|s| s.group_client_verifier()),
            crate::QuicKeyLog::default(),
        )
        .unwrap();
        let mut server =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(crypto).unwrap()));
        server.transport_config(masque_transport_config(cfg).unwrap());
        Self {
            server: quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap(),
            client: quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap(),
            roots: pki.roots.clone(),
        }
    }

    async fn connect(&self, identity: Option<&Identity>) -> (quinn::Connection, quinn::Connection) {
        let builder =
            rustls::ClientConfig::builder_with_provider(aegis_core::tls_provider::relay())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(self.roots.clone());
        let mut tls = match identity {
            Some((leaf, key)) => builder
                .with_client_auth_cert(vec![leaf.clone()], key.clone_key())
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let client = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        let dial = self
            .client
            .connect_with(client, self.server.local_addr().unwrap(), "relay.test")
            .unwrap();
        let (server, client) =
            tokio::join!(async { self.server.accept().await.unwrap().await }, dial);
        (server.unwrap(), client.unwrap())
    }
}

fn admission(deadline: Instant) -> QuicAdmission {
    admission_tests::fixture_admission(
        &Arc::new(Semaphore::new(1)),
        &Arc::new(Semaphore::new(1)),
        deadline,
    )
}

#[tokio::test]
async fn opening_credit_is_finite_even_when_read_then_promotion_moves_ten_mb() {
    let cfg = config();
    let keys = TunnelAuthKeyring::from_config(&cfg).unwrap();
    let pair = Pair::new(&cfg, &keys, &pki("relay.test"));
    let deadline = Instant::now() + Duration::from_secs(10);
    tokio::time::timeout_at(deadline, async {
        let (server, client) = pair.connect(None).await;
        limits::freeze_credit(&server);
        let mut slot = admission(deadline);
        slot.opening_connection = Some(server.clone());
        let mut streams = Vec::new();
        for _ in 0..4 {
            let (mut send, recv) = client.open_bi().await.unwrap();
            send.write_all(&vec![1; 65536]).await.unwrap();
            streams.push((send, recv));
        }
        let blocked = Duration::from_millis(100);
        assert!(timeout(blocked, client.open_bi()).await.is_err());
        let send = &mut streams[0].0;
        assert!(timeout(blocked, send.write(&[2])).await.is_err());
        let (_, mut recv) = server.accept_bi().await.unwrap();
        recv.read_exact(&mut vec![0; 65536]).await.unwrap();
        assert!(timeout(blocked, send.write(&[2])).await.is_err());
        slot.promote().unwrap();
        let _extra = client.open_bi().await.unwrap();
        let payload = vec![3; 10_000_000];
        let ((), bytes) = tokio::join!(
            async {
                send.write_all(&payload).await.unwrap();
                send.finish().unwrap();
            },
            async { recv.read_to_end(payload.len()).await.unwrap() }
        );
        assert_eq!(bytes, payload);
    })
    .await
    .unwrap();
}

type Stream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn request(
    client: quinn::Connection,
    request: http::Request<()>,
) -> (
    h3::client::Connection<h3_quinn::Connection, Bytes>,
    h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    Stream,
) {
    // Send before polling SETTINGS so even the oversized section reaches the server.
    let (driver, mut sender) = h3::client::builder()
        .build::<_, _, Bytes>(h3_quinn::Connection::new(client))
        .await
        .unwrap();
    let stream = sender.send_request(request).await.unwrap();
    (driver, sender, stream)
}

#[tokio::test]
async fn h3_enforces_field_section_limit_before_first_request_deadline() {
    let mut cfg = config();
    cfg.limits.read_timeout_ms = 2000;
    let keys = TunnelAuthKeyring::from_config(&cfg).unwrap();
    let pair = Pair::new(&cfg, &keys, &pki("relay.test"));
    for size in [2048, 17000] {
        let (server, client) = pair.connect(None).await;
        let req = http::Request::get("https://relay.test/")
            .header("x-test", "x".repeat(size))
            .body(())
            .unwrap();
        let (_driver, _sender, mut stream) = request(client.clone(), req).await;
        let deadline = Instant::now() + Duration::from_millis(cfg.limits.read_timeout_ms);
        let handler = handle_h3_connection(
            server,
            cfg.clone(),
            keys.clone(),
            RateLimiter::new(1, 60, true),
            admission(deadline),
        );
        tokio::time::timeout_at(deadline, async {
            if size > 16384 {
                let error = handler.await.unwrap_err();
                assert!(matches!(
                    error.downcast_ref::<H3StreamError>(),
                    Some(H3StreamError::HeaderTooBig { max_size: 16384, .. })
                ));
            } else {
                tokio::select! {
                    result = handler => panic!("normal request rejected: {result:?}"),
                    result = stream.recv_response() => {
                        assert_eq!(result.unwrap().status(), crate::session::decoy::http2_response(pair.client.local_addr().unwrap().port()).0.status());
                    }
                }
            }
        })
        .await
        .unwrap();
    }
}

fn device() -> Identity {
    let key = rcgen::KeyPair::generate().unwrap();
    (
        group::self_signed_identity(&key, "device").unwrap(),
        PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
}

fn group_config(pki: &Pki) -> (ServerConfig, aegis_core::owner_center::OwnerCenter) {
    use aegis_core::owner_center::{BackupPassword, CenterDraft, GroupPolicy, PrivateFileStore};
    let dir = pki._dir.path();
    let draft = CenterDraft::generate(GroupPolicy::default()).unwrap();
    let password = BackupPassword::new(hex::encode(Sha256::digest(b"fixture"))).unwrap();
    let proof = draft
        .verify_backup(&draft.seal_backup(&password).unwrap(), &password)
        .unwrap();
    let owner = draft
        .commit(&PrivateFileStore::new(dir).unwrap(), proof)
        .unwrap();
    let settings = group::GroupSettings {
        owner_record: dir.join("owner.json"),
        state_dir: dir.join("state"),
        server_id: "local".into(),
        server_key: pki.relay_key.clone(),
        ca_dir: None,
        sync_interval_secs: 60,
        startup_sync_secs: 5,
    };
    std::fs::create_dir_all(settings.ca_dir()).unwrap();
    std::fs::write(
        &settings.owner_record,
        serde_json::to_vec(&owner.record().unwrap()).unwrap(),
    )
    .unwrap();
    let mut cfg = config();
    cfg.auth_token.clear();
    cfg.transport.inner_tls = Some(hybrid_kx_tests::enrolled_identity(pki));
    cfg.transport.inner_tls_group = Some(settings);
    cfg.transport.secure_quic_authority =
        Some(aegis_core::carrier_program::SECURE_QUIC_AUTHORITY.into());
    (cfg, owner)
}

type Reply = (http::StatusCode, http::HeaderMap, Vec<u8>, bool);

async fn probe(
    pair: &Pair,
    cfg: &ServerConfig,
    keys: &TunnelAuthKeyring,
    identity: Option<&Identity>,
    datagrams: bool,
    after_tls: impl FnOnce(),
) -> Reply {
    let (server, client) = pair.connect(identity).await;
    after_tls();
    let peer = server.remote_address();
    let limiter = RateLimiter::new(1, 60, true);
    let mut req = http::Request::builder().method("CONNECT").uri(format!(
        "https://{}/",
        aegis_core::carrier_program::SECURE_QUIC_AUTHORITY
    ));
    if datagrams {
        use aegis_core::secure_channel::quic_datagram::{HEADER, VERSION};
        req = req.header(HEADER, VERSION);
    }
    let (_driver, _sender, mut stream) = request(client, req.body(()).unwrap()).await;
    let deadline = Instant::now() + Duration::from_secs(3);
    let handler = handle_h3_connection(
        server,
        cfg.clone(),
        keys.clone(),
        limiter.clone(),
        admission(deadline),
    );
    let read = async {
        let mut response = stream.recv_response().await.unwrap();
        // The two requests may straddle a wall-clock second.
        if response.status() != 200
            && !response
                .headers()
                .contains_key(aegis_core::carrier_program::DEVICE_REFUSAL_HEADER)
        {
            assert!(response.headers_mut().remove(http::header::DATE).is_some());
        }
        let mut body = Vec::new();
        if response.status() != 200 {
            while let Some(mut data) = stream.recv_data().await.unwrap() {
                body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
            }
        }
        (
            response.status(),
            response.into_parts().0.headers,
            body,
            limiter.is_banned(peer.ip()).await,
        )
    };
    tokio::select! {
        result = handler => panic!("handler ended before response: {result:?}"),
        result = tokio::time::timeout_at(deadline, read) => result.unwrap(),
    }
}

#[tokio::test]
async fn group_conceals_unknown_keys_and_refuses_only_signed_revocations() {
    use aegis_core::carrier_program::DEVICE_REFUSAL_HEADER;
    let pki = pki("relay.test");
    let (cfg, owner) = group_config(&pki);
    let keys = TunnelAuthKeyring::from_config(&cfg).unwrap();
    let pair = Pair::new(&cfg, &keys, &pki);
    let group = keys.inner_tls.as_ref().unwrap().group().unwrap();
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let listed = device();
    let unknown = device();
    let publish = |revision, revoked| {
        let mut list = group::DeviceList::draft(owner.group_id(), revision, now, owner.policy());
        list.devices.push(group::DeviceEntry {
            device_id: "listed".into(),
            spki_sha256: hex::encode(group::spki_sha256(&listed.0).unwrap()),
            role: group::Role::Device,
            revoked,
        });
        let signed = group::sign(&owner, &list).unwrap();
        group.state().write().unwrap().accept(&signed, now).unwrap();
    };
    publish(1, false);
    for udp in [false, true] {
        let absent = probe(&pair, &cfg, &keys, None, udp, || {}).await;
        let other = probe(&pair, &cfg, &keys, Some(&unknown), udp, || {}).await;
        assert_eq!(other, absent);
        assert!(absent.3);
        assert!(!absent.1.contains_key(DEVICE_REFUSAL_HEADER));
    }
    let active = probe(&pair, &cfg, &keys, Some(&listed), false, || {}).await;
    assert_eq!(active.0, 200);
    assert!(!active.3);
    // Earlier revocation is already rejected by the TLS verifier.
    let refused = probe(&pair, &cfg, &keys, Some(&listed), false, || {
        publish(2, true)
    })
    .await;
    assert_eq!(refused.0, 403);
    assert_eq!(refused.1[DEVICE_REFUSAL_HEADER], "rejected");
    assert!(!refused.3);
}

#[tokio::test]
async fn single_server_still_refuses_issued_but_unlisted_device_without_ban() {
    use aegis_core::carrier_program::{DEVICE_REFUSAL_HEADER, SECURE_QUIC_AUTHORITY};
    let pki = pki("relay.test");
    let mut identity = hybrid_kx_tests::enrolled_identity(&pki);
    identity
        .allowed_client_sha256
        .push(hex::encode(Sha256::digest(b"another device")));
    let mut cfg = config();
    cfg.auth_token.clear();
    cfg.transport.inner_tls = Some(identity);
    cfg.transport.secure_quic_authority = Some(SECURE_QUIC_AUTHORITY.into());
    let keys = TunnelAuthKeyring::from_config(&cfg).unwrap();
    let pair = Pair::new(&cfg, &keys, &pki);
    let refused = probe(
        &pair,
        &cfg,
        &keys,
        Some(&pki.device_identity()),
        false,
        || {},
    )
    .await;
    assert_eq!(refused.0, 403);
    assert_eq!(refused.1[DEVICE_REFUSAL_HEADER], "rejected");
    assert!(!refused.3);
}
