//! Security-audit finding 5: authenticated-device session fairness through the
//! production relay entry (`serve_device_carrier` -> handshake permit -> device
//! TLS -> session permit). All devices, keys, peers and targets are local
//! synthetic fixtures. Sessions are held deterministically without sleeps: an
//! admitted session waits for its Open inside the establishment deadline,
//! which this fixture sets to the 60 s maximum. Every attempt is sequential, so
//! the handshake pool is only ever occupied by the permits this test holds.
//! This does not establish deployed capacity, CDN identity or native load.
#![cfg(unix)]

use aegis_core::secure_channel::{self, ClientSettings, OpenRequest, ServerSettings, Transport};
use aegis_server::config::{TargetPolicyConfig, TargetPolicyProfile};
use aegis_server::rate_limit::RateLimiter;
use anyhow::{ensure, Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(120);
/// Index of each synthetic device certificate in the fixture.
const MULTI_IP: usize = 0;
const COLLUDER_B: usize = 1;
const COLLUDER_C: usize = 2;
const VICTIM: usize = 3;
const DEVICE_NAMES: [&str; 4] = [
    "multi-ip.test",
    "colluder-b.test",
    "colluder-c.test",
    "victim.test",
];

fn private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    Ok(())
}

struct Fixture {
    _directory: tempfile::TempDir,
    server: ServerSettings,
    devices: Vec<ClientSettings>,
}

impl Fixture {
    fn new() -> Result<Self> {
        let directory = tempfile::tempdir()?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
        let ca = params.self_signed(&ca_key)?;
        let ca_path = directory.path().join("ca.pem");
        private(&ca_path, ca.pem().as_bytes())?;
        let issue = |name: &str, usage: ExtendedKeyUsagePurpose| -> Result<_> {
            let mut params = CertificateParams::new(vec![name.into()])?;
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![usage];
            let key = KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
            let cert = params.signed_by(&key, &ca, &ca_key)?;
            let cert_path = directory.path().join(format!("{name}.pem"));
            let key_path = directory.path().join(format!("{name}.key"));
            private(&cert_path, cert.pem().as_bytes())?;
            private(&key_path, key.serialize_pem().as_bytes())?;
            Ok((
                cert_path,
                key_path,
                hex::encode(Sha256::digest(cert.der().as_ref())),
            ))
        };
        let (server_cert, server_key, _) =
            issue("inner.test", ExtendedKeyUsagePurpose::ServerAuth)?;
        let mut devices = Vec::new();
        let mut allowed = Vec::new();
        for name in DEVICE_NAMES {
            let (cert, key, fingerprint) = issue(name, ExtendedKeyUsagePurpose::ClientAuth)?;
            devices.push(ClientSettings {
                kx_floor: None,
                server_name: "inner.test".into(),
                server_ca: ca_path.clone(),
                cert,
                key,
            });
            allowed.push(fingerprint);
        }
        let mut server = ServerSettings {
            kx_floor: None,
            cert: server_cert,
            key: server_key,
            client_ca: ca_path,
            allowed_client_sha256: allowed,
            device_registry: None,
            admission: Default::default(),
            // The establishment deadline (no outer budget) and the idle timer
            // both hold an admitted session for the whole test.
            handshake_timeout_ms: 60_000,
            idle_timeout_ms: 60_000,
        };
        // Only fields that predate the device quota are set here, so this
        // exact body also runs against the unchanged source.
        server.admission.max_handshakes = 32;
        server.admission.max_handshakes_per_peer = 8;
        server.admission.max_sessions = 128;
        server.admission.max_sessions_per_peer = 32;
        Ok(Self {
            _directory: directory,
            server,
            devices,
        })
    }
}

fn policy() -> TargetPolicyConfig {
    TargetPolicyConfig {
        profile: TargetPolicyProfile::FullVpnEgress,
        allow_local_network: true,
        blocked_addresses: Vec::new(),
        allowed_ports: Vec::new(),
    }
}

fn peer(network: u8, host: u8) -> IpAddr {
    IpAddr::from([198, 18, network, host])
}

struct Session {
    client: tokio_rustls::client::TlsStream<DuplexStream>,
    serving: JoinHandle<Result<()>>,
}

impl Session {
    /// Prove the established channel still forwards: Open, ACK and an echo
    /// through an actual local target.
    async fn exercise(&mut self, target: SocketAddr, marker: &[u8; 8]) -> Result<()> {
        ensure!(
            !self.serving.is_finished(),
            "established session ended before exercise"
        );
        secure_channel::write_open(
            &mut self.client,
            &OpenRequest {
                version: 1,
                host: target.ip().to_string(),
                port: target.port(),
                transport: Transport::Tcp,
            },
        )
        .await?;
        ensure!(self.client.read_u8().await? == 0, "target Open refused");
        self.client.write_all(marker).await?;
        self.client.flush().await?;
        let mut echoed = [0u8; 8];
        self.client.read_exact(&mut echoed).await?;
        ensure!(&echoed == marker, "established session echo mismatch");
        Ok(())
    }
}

// A short-lived test outcome; the held TLS session stays inline on purpose.
#[allow(clippy::large_enum_variant)]
enum Outcome {
    Admitted(Session),
    /// The server refused after device TLS; the error is the serve result.
    Refused(anyhow::Error),
}

async fn attempt(
    server: &secure_channel::Server,
    device: &ClientSettings,
    peer: IpAddr,
) -> Result<Outcome> {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (admitted_tx, admitted_rx) = tokio::sync::oneshot::channel::<()>();
    let inner = server.clone();
    let serving = tokio::spawn(async move {
        let policy = policy();
        let limiter = RateLimiter::new(5, 60, false);
        aegis_server::session::serve_device_carrier(
            server_io,
            inner,
            &policy,
            &limiter,
            Some(peer),
            move || {
                let _ = admitted_tx.send(());
                Ok(())
            },
            None,
        )
        .await
    });
    let connected = secure_channel::Client::load(device)?
        .connect(client_io)
        .await;
    // The callback runs only after the server holds the session permit; its
    // sender is dropped without a value only when the server refused.
    match admitted_rx.await {
        Ok(()) => Ok(Outcome::Admitted(Session {
            client: connected.context("admitted session lost its client TLS")?,
            serving,
        })),
        Err(_) => {
            let error = match serving.await? {
                Ok(()) => anyhow::anyhow!("server ended without admission or error"),
                Err(error) => error,
            };
            Ok(Outcome::Refused(error))
        }
    }
}

fn capacity_refusal(error: &anyhow::Error) -> bool {
    error.downcast_ref::<std::io::Error>().is_some_and(|error| {
        error.kind() == std::io::ErrorKind::WouldBlock
            && secure_channel::AuthenticationFailure::from_io(error).is_none()
    })
}

/// Open sessions for `device` from `peer` until the server refuses one or
/// `limit` are held. Returns the refusal, which must be a capacity refusal.
async fn fill(
    server: &secure_channel::Server,
    device: &ClientSettings,
    peer: IpAddr,
    limit: usize,
    held: &mut Vec<Session>,
) -> Result<usize> {
    let mut admitted = 0;
    while admitted < limit {
        match attempt(server, device, peer).await? {
            Outcome::Admitted(session) => {
                held.push(session);
                admitted += 1;
            }
            Outcome::Refused(error) => {
                ensure!(
                    capacity_refusal(&error),
                    "refusal was not a capacity refusal: {error:#}"
                );
                break;
            }
        }
    }
    Ok(admitted)
}

async fn echo_target() -> Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    Ok((address, task))
}

fn marker(kind: u8, index: usize) -> [u8; 8] {
    let mut marker = *b"v?-live!";
    marker[1] = b'0' + index as u8;
    marker[3] = kind;
    marker
}

/// One device on several peer identities, two colluding authorized devices and
/// a saturated handshake pool must neither displace the victim's established
/// sessions nor keep the victim from its own sessions.
#[tokio::test(flavor = "current_thread")]
async fn colluding_devices_and_handshake_saturation_cannot_starve_another_device() -> Result<()> {
    timeout(DEADLINE, starvation_scenario())
        .await
        .context("device quota test wall-clock bound")?
}

async fn starvation_scenario() -> Result<()> {
    let fixture = Fixture::new()?;
    let server = secure_channel::Server::load(&fixture.server)?;
    let (target, target_task) = echo_target().await?;
    let devices = &fixture.devices;
    let victim_peer = peer(0, 1);

    // The victim is established before the attack.
    let mut victim = Vec::new();
    let baseline = fill(&server, &devices[VICTIM], victim_peer, 2, &mut victim).await?;
    ensure!(baseline == 2, "victim baseline sessions refused");

    // One authorized device spreads over four peer identities, then two
    // colluding authorized devices each use their own identity.
    let mut attackers = Vec::new();
    let mut multi_ip = 0;
    for host in 1..=4 {
        let device = &devices[MULTI_IP];
        multi_ip += fill(&server, device, peer(1, host), 32, &mut attackers).await?;
    }
    let device = &devices[COLLUDER_B];
    let colluder_b = fill(&server, device, peer(2, 1), 32, &mut attackers).await?;
    let device = &devices[COLLUDER_C];
    let colluder_c = fill(&server, device, peer(3, 1), 32, &mut attackers).await?;
    let held = format!("multi_ip={multi_ip} colluder_b={colluder_b} colluder_c={colluder_c}");
    eprintln!("attack held: {held} victim={}", victim.len());

    // Saturate the handshake pool from four further identities.
    let mut handshakes = Vec::new();
    for host in 1..=4 {
        for _ in 0..8 {
            handshakes.push(server.try_acquire_handshake(Some(peer(4, host)))?);
        }
    }
    ensure!(
        server.try_acquire_handshake(Some(peer(4, 5))).is_err(),
        "handshake pool was not saturated"
    );

    // No eviction: the victim's established sessions still forward.
    for (index, session) in victim.iter_mut().enumerate() {
        session
            .exercise(target, &marker(b'l', index))
            .await
            .with_context(|| format!("victim session {index} displaced"))?;
    }

    // One handshake slot frees. The multi-IP device authenticates from a
    // fresh identity; its refusal must hand the slot back at once.
    drop(handshakes.pop());
    match attempt(&server, &devices[MULTI_IP], peer(1, 9)).await? {
        Outcome::Refused(error) => ensure!(
            capacity_refusal(&error),
            "attacker refusal was not a capacity refusal: {error:#}"
        ),
        Outcome::Admitted(session) => {
            attackers.push(session);
            anyhow::bail!("attacker device admitted beyond its share");
        }
    }

    // The victim still gets new sessions up to its protected floor (8).
    let before = victim.len();
    let device = &devices[VICTIM];
    let gained = fill(&server, device, victim_peer, 8 - before, &mut victim).await?;
    ensure!(
        victim.len() == 8,
        "victim starved: held {before} before the attack, gained {gained} after it ({held})"
    );
    for (index, session) in victim.iter_mut().enumerate().skip(before) {
        session
            .exercise(target, &marker(b'n', index))
            .await
            .with_context(|| format!("victim new session {index} did not forward"))?;
    }

    drop(handshakes);
    let mut serving = Vec::new();
    for session in victim.into_iter().chain(attackers) {
        drop(session.client);
        serving.push(session.serving);
    }
    for task in serving {
        // Each owner ends after its client closes; the result itself is the
        // ordinary EOF/close outcome.
        let _ = task.await?;
    }
    target_task.abort();
    Ok(())
}

/// Like `attempt`, with a lifetime callback that refuses after the server
/// already holds the session permit (an error path after admission).
async fn attempt_refused_after_admission(
    server: &secure_channel::Server,
    device: &ClientSettings,
    peer: IpAddr,
) -> Result<anyhow::Error> {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let inner = server.clone();
    let serving = tokio::spawn(async move {
        let policy = policy();
        let limiter = RateLimiter::new(5, 60, false);
        aegis_server::session::serve_device_carrier(
            server_io,
            inner,
            &policy,
            &limiter,
            Some(peer),
            || Err(std::io::Error::other("fixture lifetime refused")),
            None,
        )
        .await
    });
    let _client = secure_channel::Client::load(device)?
        .connect(client_io)
        .await;
    match serving.await? {
        Ok(()) => anyhow::bail!("refusing lifetime callback was not reported"),
        Err(error) => Ok(error),
    }
}

/// Every way an admitted session ends returns its device slot: client close,
/// refused target, malformed Open and a lifetime refusal after admission.
#[tokio::test(flavor = "current_thread")]
async fn device_session_slots_return_on_close_and_error_paths() -> Result<()> {
    timeout(DEADLINE, release_scenario())
        .await
        .context("device quota release wall-clock bound")?
}

async fn release_scenario() -> Result<()> {
    let mut fixture = Fixture::new()?;
    fixture.server.admission.max_sessions_per_device = Some(2);
    let server = secure_channel::Server::load(&fixture.server)?;
    let device = &fixture.devices[VICTIM];
    let quota_refused = |outcome: Outcome| match outcome {
        Outcome::Refused(error) => {
            capacity_refusal(&error) && format!("{error:#}").contains("device session quota")
        }
        Outcome::Admitted(_) => false,
    };
    // Each session uses its own peer identity: only the device quota binds.
    let mut first = match attempt(&server, device, peer(5, 1)).await? {
        Outcome::Admitted(session) => session,
        Outcome::Refused(error) => anyhow::bail!("first session refused: {error:#}"),
    };
    let mut second = match attempt(&server, device, peer(5, 2)).await? {
        Outcome::Admitted(session) => session,
        Outcome::Refused(error) => anyhow::bail!("second session refused: {error:#}"),
    };
    ensure!(server.established_sessions() == 2);
    ensure!(
        quota_refused(attempt(&server, device, peer(5, 3)).await?),
        "device quota not enforced across identities"
    );

    // Client close.
    drop(first.client);
    let _ = first.serving.await?;
    ensure!(server.established_sessions() == 1, "close leaked a slot");
    first = match attempt(&server, device, peer(5, 4)).await? {
        Outcome::Admitted(session) => session,
        Outcome::Refused(error) => anyhow::bail!("slot not returned by close: {error:#}"),
    };

    // Refused target: the server answers ACK 1 and ends with an error.
    let closed = TcpListener::bind("127.0.0.1:0").await?;
    let closed_address = closed.local_addr()?;
    drop(closed);
    let request = OpenRequest {
        version: 1,
        host: closed_address.ip().to_string(),
        port: closed_address.port(),
        transport: Transport::Tcp,
    };
    secure_channel::write_open(&mut first.client, &request).await?;
    ensure!(
        first.client.read_u8().await? == 1,
        "closed target was acknowledged"
    );
    ensure!(
        first.serving.await?.is_err(),
        "refused target reported success"
    );
    ensure!(
        server.established_sessions() == 1,
        "refused target leaked a slot"
    );

    // Malformed Open: a zero-length frame is refused before any target work.
    second.client.write_all(&[0, 0]).await?;
    second.client.flush().await?;
    ensure!(
        second.serving.await?.is_err(),
        "malformed Open reported success"
    );
    ensure!(
        server.established_sessions() == 0,
        "malformed Open leaked a slot"
    );

    // Lifetime refusal after the session permit was taken.
    let error = attempt_refused_after_admission(&server, device, peer(5, 5)).await?;
    ensure!(
        format!("{error:#}").contains("fixture lifetime refused"),
        "unexpected post-admission error: {error:#}"
    );
    ensure!(
        server.established_sessions() == 0,
        "lifetime refusal leaked a slot"
    );

    // The whole quota is available again, and still bounded.
    let mut held = Vec::new();
    for host in 6..=7 {
        match attempt(&server, device, peer(5, host)).await? {
            Outcome::Admitted(session) => held.push(session),
            Outcome::Refused(error) => anyhow::bail!("quota not fully returned: {error:#}"),
        }
    }
    ensure!(
        quota_refused(attempt(&server, device, peer(5, 8)).await?),
        "device quota not enforced after release"
    );
    for session in held {
        drop(session.client);
        let _ = session.serving.await?;
    }
    ensure!(
        server.established_sessions() == 0,
        "final close leaked a slot"
    );
    Ok(())
}
