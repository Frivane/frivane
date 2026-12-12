//! Clients behind the operator's own first hop share one peer address. One
//! of them that keeps failing must not lock the others out (gRPC and QUIC).
use aegis_core::own_fleet::{Fleet, Manifest, Server, ServerRole, SignedManifest, Trust, SCHEMA};
use aegis_core::tunnel::{open_tunnel_response, seal_tunnel_request, TunnelRequest, TunnelStatus};
use aegis_server::config::{ServerConfig, TargetPolicyConfig, TargetPolicyProfile};
use aegis_server::first_hop::{Forwarder, Limits};
use bytes::{Buf, Bytes};
use rcgen::{generate_simple_self_signed, CertifiedKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

#[path = "support/loopback_port.rs"]
mod loopback_port;

// Public synthetic fixture credentials; never substitute an operational token.
const TOKEN: &str = "af7e3598d0ce822bd30c46f087e6019cb45256315ad54f885d3244e8c239a1c7";
const WRONG: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const BAN_AFTER: u32 = 2;
const BOUND: Duration = Duration::from_secs(30);

struct Owned<T>(JoinHandle<T>);

impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn now() -> u64 {
    aegis_core::secure_channel::registry::unix_now().unwrap()
}

/// A signed two-hop fleet: `entry` forwards to the relay at `exit`.
fn fleet(exit: SocketAddr) -> Fleet {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let trust = Trust {
        fleet_id: "ab".repeat(32),
        signing_key: key.public_key_raw().try_into().unwrap(),
        mldsa65_key: None,
        device_ca_sha256: "cd".repeat(32),
    };
    let server = |id: &str, role| Server {
        id: id.into(),
        relay: exit,
        enrollment: exit,
        outer_server_name: "exit.example.invalid".into(),
        inner_server_name: "inner.example.invalid".into(),
        enrollment_server_name: "enroll.example.invalid".into(),
        outer_ca_sha256: "ef".repeat(32),
        inner_ca_sha256: "ef".repeat(32),
        device_ca_sha256: "cd".repeat(32),
        role,
        exit_country: None,
    };
    let hop = ServerRole::FirstHop {
        next_server_id: "exit".into(),
    };
    let mut entry = server("entry", hop);
    entry.relay = "127.0.0.1:443".parse().unwrap();
    let manifest = Manifest {
        schema: SCHEMA.into(),
        fleet_id: trust.fleet_id.clone(),
        revision: 1,
        issued_at_unix_secs: now() - 1,
        expires_at_unix_secs: now() + 300,
        servers: vec![entry, server("exit", ServerRole::Direct)],
        home_exits: vec![],
    };
    let signature = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            key.serialize_der(),
        )))
        .unwrap()
        .choose_scheme(&[rustls::SignatureScheme::ED25519])
        .unwrap()
        .sign(&manifest.signing_bytes().unwrap())
        .unwrap();
    let document = serde_json::to_vec(&SignedManifest {
        manifest,
        signature: hex::encode(signature),
    })
    .unwrap();
    trust.verify(&document, now(), None).unwrap()
}

/// A relay behind a real first hop, and a local target for its tunnels.
struct Chain {
    _dir: tempfile::TempDir,
    cert: CertificateDer<'static>,
    grpc_path: String,
    entry: SocketAddr,
    target_port: u16,
    _tasks: (
        Owned<anyhow::Result<()>>,
        Owned<std::io::Result<()>>,
        Owned<()>,
    ),
}

impl Chain {
    async fn start(first_hop_peers: Vec<IpAddr>) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let CertifiedKey { cert, key_pair } =
            generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.pem()).unwrap();
        aegis_core::secret_file::write_private_new(&key_path, key_pair.serialize_pem().as_bytes())
            .unwrap();
        let exit = loopback_port::claim_v4_free_for_both();
        let mut cfg = ServerConfig {
            research: None,
            listen: exit.to_string(),
            cert: cert_path,
            key: key_path,
            auth_token: TOKEN.into(),
            legacy_auth_tokens: Vec::new(),
            process_alias: None,
            logging: Default::default(),
            fallback: "close".into(),
            limits: Default::default(),
            rate_limit: Default::default(),
            target_policy: TargetPolicyConfig {
                profile: TargetPolicyProfile::FullVpnEgress,
                allow_local_network: true,
                ..Default::default()
            },
            transport: Default::default(),
            bundle_endpoint: Default::default(),
        };
        cfg.limits.shutdown_grace_ms = 0;
        cfg.rate_limit.enabled = true;
        cfg.rate_limit.max_auth_failures_per_ip = BAN_AFTER;
        cfg.rate_limit.first_hop_peers = first_hop_peers;
        let grpc_path = cfg.transport.grpc_path.clone();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let relay = Owned(tokio::spawn(aegis_server::run_server_with_shutdown(
            cfg,
            Some(ready_tx),
            std::future::pending(),
        )));
        ready_rx.await.expect("relay readiness");
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let target = Owned(tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = target.accept().await {
                held.push(stream);
            }
        }));
        let hop = Forwarder::bind(
            &fleet(exit),
            "entry",
            "127.0.0.1:0".parse().unwrap(),
            Limits::default(),
            now(),
        )
        .await
        .unwrap();
        let entry = hop.local_addr().unwrap();
        Self {
            _dir: dir,
            cert: cert.der().clone(),
            grpc_path,
            entry,
            target_port,
            _tasks: (
                relay,
                Owned(tokio::spawn(hop.run(std::future::pending()))),
                target,
            ),
        }
    }

    fn tls(&self, alpn: &[u8]) -> rustls::ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.clone()).unwrap();
        let mut config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![alpn.to_vec()];
        config
    }

    fn open(&self, token: &str) -> Vec<u8> {
        let request = TunnelRequest {
            host: "127.0.0.1".into(),
            port: self.target_port,
        };
        seal_tunnel_request(&request, token.as_bytes()).unwrap()
    }

    /// Open one gRPC tunnel through the first hop. False is any refusal.
    async fn grpc(&self, token: &str) -> bool {
        let attempt = async {
            let tcp = TcpStream::connect(self.entry).await?;
            let tls = tokio_rustls::TlsConnector::from(Arc::new(self.tls(b"h2")))
                .connect(ServerName::try_from("localhost")?, tcp)
                .await?;
            let (mut client, connection) = h2::client::handshake(tls).await?;
            let _connection = Owned(tokio::spawn(async move {
                let _ = connection.await;
            }));
            let request = http::Request::builder()
                .method("POST")
                .uri(&self.grpc_path)
                .header("content-type", "application/grpc")
                .header("te", "trailers")
                .body(())?;
            let (response, mut send) = client.send_request(request, false)?;
            let open = self.open(token);
            let mut frame = vec![0];
            frame.extend_from_slice(&(open.len() as u32).to_be_bytes());
            frame.extend_from_slice(&open);
            send.send_data(Bytes::from(frame), false)?;
            let mut body = response.await?.into_body();
            let mut reply = Vec::new();
            while reply.len() < 5
                || reply.len() < 5 + u32::from_be_bytes(reply[1..5].try_into()?) as usize
            {
                let Some(chunk) = body.data().await else {
                    anyhow::bail!("closed");
                };
                reply.extend_from_slice(&chunk?);
            }
            anyhow::Ok(open_tunnel_response(&reply[5..], TOKEN.as_bytes())?.status)
        };
        matches!(
            tokio::time::timeout(Duration::from_secs(10), attempt).await,
            Ok(Ok(TunnelStatus::Ok))
        )
    }

    /// Open one HTTP/3 tunnel through the first hop. False is any refusal.
    async fn quic(&self, token: &str) -> bool {
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(self.tls(b"h3")).unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let attempt = async {
            let connection = endpoint.connect(self.entry, "localhost")?.await?;
            let (mut driver, mut sender) = h3::client::builder()
                .build::<_, _, Bytes>(h3_quinn::Connection::new(connection.clone()))
                .await?;
            let _driver = Owned(tokio::spawn(async move { driver.wait_idle().await }));
            let request = http::Request::builder()
                .method("CONNECT")
                .uri(format!("https://127.0.0.1:{}", self.target_port))
                .body(())?;
            let mut stream = sender.send_request(request).await?;
            stream.send_data(Bytes::from(self.open(token))).await?;
            anyhow::ensure!(stream.recv_response().await?.status().is_success());
            let Some(mut reply) = stream.recv_data().await? else {
                anyhow::bail!("closed");
            };
            let reply = reply.copy_to_bytes(reply.remaining());
            anyhow::Ok(open_tunnel_response(&reply, TOKEN.as_bytes())?.status)
        };
        let accepted = matches!(
            tokio::time::timeout(Duration::from_secs(10), attempt).await,
            Ok(Ok(TunnelStatus::Ok))
        );
        endpoint.close(quinn::VarInt::from_u32(0), b"attempt done");
        accepted
    }
}

#[tokio::test]
async fn a_failing_client_behind_a_first_hop_does_not_lock_out_the_others() {
    tokio::time::timeout(BOUND, async {
        let chain = Chain::start(vec!["127.0.0.1".parse().unwrap()]).await;
        assert!(chain.grpc(TOKEN).await, "gRPC works through the first hop");
        assert!(chain.quic(TOKEN).await, "QUIC works through the first hop");
        for _ in 0..2 * BAN_AFTER {
            assert!(!chain.grpc(WRONG).await);
            assert!(!chain.quic(WRONG).await);
        }
        assert!(chain.grpc(TOKEN).await, "gRPC after another's failures");
        assert!(chain.quic(TOKEN).await, "QUIC after another's failures");
    })
    .await
    .expect("shared address deadline");
}

/// The control: without the setting the same failures ban the shared address,
/// on both transports at once.
#[tokio::test]
async fn an_unknown_forwarder_is_still_one_client() {
    tokio::time::timeout(BOUND, async {
        let chain = Chain::start(Vec::new()).await;
        assert!(chain.grpc(TOKEN).await);
        assert!(chain.quic(TOKEN).await);
        for _ in 0..BAN_AFTER {
            assert!(!chain.grpc(WRONG).await);
        }
        assert!(!chain.grpc(TOKEN).await);
        assert!(!chain.quic(TOKEN).await);
    })
    .await
    .expect("control deadline");
}
