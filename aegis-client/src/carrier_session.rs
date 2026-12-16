//! One establishment decision for every carrier in the signed pool, and the
//! on-disk carrier memory.
//!
//! [`classify_carrier_failure`] is the decision: a typed block signal
//! ([`DialFailure`], [`OuterHandshakeInterrupted`], [`CarrierUnavailable`])
//! may try the next carrier; anything else, including a certificate, ECH or
//! identity refusal, stops. The Linux client's relay loop applies it through
//! `retryable_pre_auth_failure`. [`open_pool`] is the same walk for a
//! platform opener (not yet used by the macOS extension, which keeps its own
//! equivalent classifier). There is no native-egress outcome here.
//!
//! [`load_memory`] and [`store_memory`] read and replace one profile's memory
//! file in a directory the caller supplies.

use aegis_core::brain::carrier_failover::{CarrierEstablishDecision, CarrierSignal};
use std::future::Future;

mod memory;
pub use memory::*;
pub mod reset_command;

pub use aegis_core::brain::carrier_failover::CarrierEstablishDecision as Decision;

/// The dial failed before any carrier bytes were authenticated.
#[derive(Debug, thiserror::Error)]
#[error("secure relay {protocol} dial failed: {io}")]
pub struct DialFailure {
    protocol: &'static str,
    #[source]
    io: std::io::Error,
}

impl DialFailure {
    /// A TCP dial.
    pub fn new(io: std::io::Error) -> Self {
        Self {
            protocol: "TCP",
            io,
        }
    }

    /// An enrolled QUIC dial. A handshake the peer never answered is a
    /// timeout; anything else keeps the error Quinn reported.
    pub fn quic(error: quinn::ConnectionError) -> Self {
        let kind = match &error {
            quinn::ConnectionError::TimedOut => std::io::ErrorKind::TimedOut,
            _ => std::io::ErrorKind::Other,
        };
        Self {
            protocol: "QUIC",
            io: std::io::Error::new(kind, error),
        }
    }

    pub fn is_quic_timeout(&self) -> bool {
        self.protocol == "QUIC" && self.io.kind() == std::io::ErrorKind::TimedOut
    }

    pub fn io(&self) -> &std::io::Error {
        &self.io
    }
}

/// The outer carrier answered, or failed, before device authentication.
#[derive(Debug, thiserror::Error)]
#[error("secure carrier unavailable before device authentication: {0}")]
pub struct CarrierUnavailable(#[source] anyhow::Error);

impl CarrierUnavailable {
    pub fn new(error: anyhow::Error) -> Self {
        Self(error)
    }

    pub fn error(&self) -> &anyhow::Error {
        &self.0
    }
}

/// Outer TLS was cut at the transport layer, or by an alert nobody proved to
/// be the server's. Certificate and ECH refusals are not this error and stay
/// a stop.
#[derive(Debug, thiserror::Error)]
#[error("secure carrier outer TLS handshake interrupted before device authentication: {0}")]
pub struct OuterHandshakeInterrupted(#[source] std::io::Error);

impl OuterHandshakeInterrupted {
    pub fn new(error: std::io::Error) -> Self {
        Self(error)
    }
}

/// This client's own pool of outer connections has no stream left for the
/// flow. Nothing reached the server, so it is no signal about the carrier.
#[derive(Debug, thiserror::Error)]
#[error("outer http/2 pool has no stream slot")]
pub struct PoolSaturated;

pub fn dial_failure(error: std::io::Error) -> anyhow::Error {
    DialFailure::new(error).into()
}

/// Classify one failed open. A block signal may advance the pool. Certificate,
/// ECH and identity failures are not these errors, so they stop the session
/// even when the message also says "reset" or "timeout".
pub fn classify_carrier_failure(error: &anyhow::Error) -> CarrierEstablishDecision {
    match switched_signal(error) {
        Some(signal) => CarrierEstablishDecision::Switch(signal),
        None => CarrierEstablishDecision::Stop,
    }
}

pub trait CarrierOpener {
    type Opened;
    fn open(
        &mut self,
        index: usize,
    ) -> impl Future<Output = Result<Self::Opened, anyhow::Error>> + Send;
}

#[derive(Debug)]
pub enum PoolOutcome<T> {
    Opened {
        index: usize,
        session: T,
    },
    /// The opener stopped on this carrier. Later carriers were not tried.
    Stopped {
        index: usize,
    },
    /// Every carrier in `order` returned a block signal.
    Exhausted,
}

/// Try `order` until one open succeeds. A stop ends the walk.
pub async fn open_pool<O: CarrierOpener>(
    order: &[usize],
    opener: &mut O,
) -> PoolOutcome<O::Opened> {
    for &index in order {
        match opener.open(index).await {
            Ok(session) => return PoolOutcome::Opened { index, session },
            Err(error) => match classify_carrier_failure(&error) {
                CarrierEstablishDecision::Switch(_) => continue,
                CarrierEstablishDecision::Stop | CarrierEstablishDecision::Opened => {
                    return PoolOutcome::Stopped { index };
                }
            },
        }
    }
    PoolOutcome::Exhausted
}

mod local_network;
pub use local_network::{note_path_changed, set_route_probe, PATH_CHANGE_WINDOW};

pub fn switched_signal(error: &anyhow::Error) -> Option<CarrierSignal> {
    if crate::carrier_protection::refused(error) {
        return None;
    }
    if error.chain().any(|cause| cause.is::<PoolSaturated>()) {
        return None;
    }
    for cause in error.chain() {
        if let Some(failure) = cause.downcast_ref::<DialFailure>() {
            if local_network::is_local(failure.io()) {
                return None;
            }
            return Some(if failure.io().kind() == std::io::ErrorKind::TimedOut {
                CarrierSignal::DialTimeout
            } else {
                CarrierSignal::DialRefused
            });
        }
        if cause.is::<OuterHandshakeInterrupted>() {
            return Some(CarrierSignal::HandshakeReset);
        }
        if let Some(unavailable) = cause.downcast_ref::<CarrierUnavailable>() {
            let inner = unavailable.error();
            if inner
                .chain()
                .any(|item| item.is::<tokio::time::error::Elapsed>())
            {
                return Some(CarrierSignal::EstablishmentTimeout);
            }
            if inner.chain().any(|item| {
                item.is::<OuterHandshakeInterrupted>()
                    || item.downcast_ref::<std::io::Error>().is_some_and(|io| {
                        matches!(
                            io.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::UnexpectedEof
                                | std::io::ErrorKind::BrokenPipe
                        )
                    })
            }) {
                return Some(CarrierSignal::HandshakeReset);
            }
            return Some(CarrierSignal::EdgeRefused);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::brain::carrier_failover::{
        CarrierFailover, CarrierFailoverSettings, CarrierOutcome, NetworkKey,
    };
    #[cfg(unix)]
    use std::time::SystemTime;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    fn policy() -> CarrierFailoverSettings {
        CarrierFailoverSettings {
            base_cooldown_ms: 1_000,
            max_cooldown_ms: 8_000,
            ..Default::default()
        }
    }

    struct Scripted {
        results: Vec<Result<&'static str, anyhow::Error>>,
    }

    impl CarrierOpener for Scripted {
        type Opened = &'static str;
        fn open(
            &mut self,
            _index: usize,
        ) -> impl Future<Output = Result<Self::Opened, anyhow::Error>> + Send {
            let next = self
                .results
                .pop()
                .unwrap_or_else(|| Err(anyhow::anyhow!("no scripted carrier")));
            async move { next }
        }
    }

    #[test]
    fn certificate_ech_and_identity_text_stops_even_if_it_mentions_a_block() {
        for message in [
            "certificate verify failed after reset",
            "ECH required but the server sent retry configs and then timed out",
            "device identity rejected the inner handshake",
        ] {
            let error = anyhow::anyhow!(message);
            assert_eq!(
                classify_carrier_failure(&error),
                CarrierEstablishDecision::Stop,
                "{message}"
            );
            assert!(switched_signal(&error).is_none());
        }
    }

    /// The Windows guest saw 110 of 208 connects end on a full local pool;
    /// each was taken for a refusal by the server and cooled the carrier down.
    #[test]
    fn a_full_local_pool_is_no_signal_about_the_carrier() {
        let error: anyhow::Error = CarrierUnavailable::new(PoolSaturated.into()).into();
        assert!(switched_signal(&error).is_none());
        assert_eq!(
            classify_carrier_failure(&error),
            CarrierEstablishDecision::Stop
        );
        let error = anyhow::Error::from(PoolSaturated).context("relay tunnel");
        assert!(switched_signal(&error).is_none());
        // The server's own refusal before authentication stays a signal.
        let refused: anyhow::Error =
            CarrierUnavailable::new(anyhow::anyhow!("secure carrier rejected with HTTP 503"))
                .into();
        assert_eq!(switched_signal(&refused), Some(CarrierSignal::EdgeRefused));
    }

    /// Carrier A answered with ICMP host unreachable while the path is up
    /// (no change of path recorded, no route probe): a refusal, so the pool
    /// moves on to carrier B. Right after a change of path the same answer
    /// is the network (`local_network` tests): no rest, no switch.
    #[tokio::test]
    async fn an_unreachable_answer_on_a_live_path_moves_to_the_next_carrier() {
        let unreachable = || {
            anyhow::Error::from(DialFailure::new(std::io::Error::from(
                std::io::ErrorKind::HostUnreachable,
            )))
        };
        assert_eq!(
            switched_signal(&unreachable()),
            Some(CarrierSignal::DialRefused)
        );
        let mut opener = Scripted {
            results: vec![Ok("second"), Err(unreachable())],
        };
        let outcome = open_pool(&[0, 1], &mut opener).await;
        assert!(matches!(outcome, PoolOutcome::Opened { index: 1, .. }));
        let local = anyhow::Error::from(DialFailure::new(std::io::Error::from(
            std::io::ErrorKind::AddrNotAvailable,
        )));
        assert!(switched_signal(&local).is_none());
        assert_eq!(
            classify_carrier_failure(&local),
            CarrierEstablishDecision::Stop
        );
    }

    #[tokio::test]
    async fn stop_does_not_open_the_next_carrier() {
        let mut opener = Scripted {
            results: vec![
                Ok("second"),
                Err(anyhow::anyhow!("certificate verify failed")),
            ],
        };
        let outcome = open_pool(&[0, 1], &mut opener).await;
        assert!(matches!(outcome, PoolOutcome::Stopped { index: 0 }));
        assert_eq!(opener.results.len(), 1, "the next carrier stays unused");
    }

    struct TcpPair {
        blocked: std::net::SocketAddr,
        open: std::net::SocketAddr,
        released: bool,
    }

    impl CarrierOpener for TcpPair {
        type Opened = Vec<u8>;
        fn open(
            &mut self,
            index: usize,
        ) -> impl Future<Output = Result<Self::Opened, anyhow::Error>> + Send {
            let address = if index == 0 && !self.released {
                self.blocked
            } else {
                self.open
            };
            async move {
                let mut stream = TcpStream::connect(address).await.map_err(dial_failure)?;
                stream.write_all(b"ping").await?;
                let mut buf = [0; 4];
                stream.read_exact(&mut buf).await?;
                Ok(buf.to_vec())
            }
        }
    }

    struct UdpEcho {
        silent: std::net::SocketAddr,
        echo: std::net::SocketAddr,
    }

    impl CarrierOpener for UdpEcho {
        type Opened = Vec<u8>;
        fn open(
            &mut self,
            index: usize,
        ) -> impl Future<Output = Result<Self::Opened, anyhow::Error>> + Send {
            let target = if index == 0 { self.silent } else { self.echo };
            let expect_reply = index != 0;
            async move {
                let socket = UdpSocket::bind("127.0.0.1:0").await.map_err(dial_failure)?;
                socket
                    .send_to(b"ping", target)
                    .await
                    .map_err(dial_failure)?;
                let mut buf = [0; 4];
                let received =
                    tokio::time::timeout(Duration::from_millis(200), socket.recv_from(&mut buf))
                        .await;
                match received {
                    Ok(Ok((n, _))) if expect_reply => Ok(buf[..n].to_vec()),
                    _ => Err(dial_failure(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "udp carrier silent",
                    ))),
                }
            }
        }
    }

    #[tokio::test]
    async fn tcp_pool_switches_away_from_a_block_and_returns_after_cooldown() {
        let blocked = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blocked_addr = blocked.local_addr().unwrap();
        let open_addr = open.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                if let Ok((mut stream, _)) = open.accept().await {
                    let mut buf = [0; 4];
                    if stream.read_exact(&mut buf).await.is_ok() {
                        let _ = stream.write_all(b"pong").await;
                    }
                }
            }
        });
        drop(blocked);

        let mut opener = TcpPair {
            blocked: blocked_addr,
            open: open_addr,
            released: false,
        };
        let first = open_pool(&[0, 1], &mut opener).await;
        let PoolOutcome::Opened { index, session } = first else {
            panic!("blocked direct carrier did not yield to the open one");
        };
        assert_eq!(index, 1);
        assert_eq!(session, b"pong");

        let now = Instant::now();
        let mut brain = CarrierFailover::new(policy(), 2).unwrap();
        let network = NetworkKey::derive(&[5; 32], &[b"synthetic-pool-network"]);
        brain.record(
            network,
            0,
            CarrierOutcome::Failed(CarrierSignal::DialRefused),
            now,
        );
        let bytes = brain.export_memory(now).unwrap();
        let mut restored = CarrierFailover::new(policy(), 2).unwrap();
        restored.import_memory(&bytes, now).unwrap();
        assert_eq!(restored.plan(network, now).order, vec![1, 0]);

        let later = now + Duration::from_millis(1_000);
        let plan = restored.plan(network, later);
        assert_eq!(plan.trial, Some(0));
        opener.released = true;
        let returned = open_pool(&plan.order, &mut opener).await;
        assert!(matches!(returned, PoolOutcome::Opened { index: 0, .. }));
    }

    #[tokio::test]
    async fn udp_pool_carries_a_datagram_through_the_selected_carrier() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0; 4];
            if let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });
        let mut opener = UdpEcho {
            silent: silent_addr,
            echo: echo_addr,
        };
        let outcome = open_pool(&[0, 1], &mut opener).await;
        let PoolOutcome::Opened { index, session } = outcome else {
            panic!("udp carrier did not answer");
        };
        assert_eq!(index, 1);
        assert_eq!(session, b"ping");
        drop(silent);
    }

    #[cfg(unix)]
    #[test]
    fn persistent_salt_survives_reload_and_rotation_wipes_records() {
        use aegis_core::brain::carrier_failover::CarrierSignal;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::time::SystemTime;
        let dir = std::env::temp_dir().join(format!(
            "aegis-network-salt-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let now = SystemTime::now();
        let salt = network_salt(&dir, now).unwrap();
        let meta = std::fs::symlink_metadata(dir.join("network-salt")).unwrap();
        assert!(meta.file_type().is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(meta.nlink(), 1);
        assert_eq!(network_salt(&dir, now).unwrap(), salt);
        let key = NetworkKey::derive(&salt, &[b"eth0", &[192, 0, 2, 1], b"aa"]);
        let mut brain = CarrierFailover::new(
            CarrierFailoverSettings {
                persistent_network_salt: true,
                ..policy()
            },
            2,
        )
        .unwrap();
        let instant = Instant::now();
        brain.record(
            key,
            0,
            CarrierOutcome::Failed(CarrierSignal::DialRefused),
            instant,
        );
        let identity = [7u8; 32];
        store_memory(&dir, &identity, &brain, instant).unwrap();
        std::fs::write(dir.join("notes"), b"keep").unwrap();
        let mut restored = CarrierFailover::new(policy(), 2).unwrap();
        assert!(load_memory(&dir, &identity, &mut restored, instant).unwrap());
        assert_eq!(restored.plan(key, instant).order, vec![1, 0]);

        let stale = now - NETWORK_SALT_ROTATION - Duration::from_secs(1);
        let mut bytes = std::fs::read(dir.join("network-salt")).unwrap();
        let created = stale
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        bytes[..8].copy_from_slice(&created.to_be_bytes());
        std::fs::write(dir.join("network-salt"), &bytes).unwrap();
        std::fs::set_permissions(
            dir.join("network-salt"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let rotated = network_salt(&dir, now).unwrap();
        assert_ne!(rotated, salt);
        assert_eq!(std::fs::read(dir.join("notes")).unwrap(), b"keep");
        let mut wiped = CarrierFailover::new(policy(), 2).unwrap();
        assert!(!load_memory(&dir, &identity, &mut wiped, instant).unwrap());
        assert_eq!(wiped.plan(key, instant).order, vec![0, 1]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A salt dated in the future (a clock that was ahead when it was written
    /// and has since been corrected) is rotated like a stale one, instead of
    /// disabling the memory until someone deletes the file.
    #[cfg(unix)]
    #[test]
    fn future_dated_salt_is_rotated_not_refused_forever() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "aegis-network-salt-future-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let now = SystemTime::now();
        let ahead = now + Duration::from_secs(24 * 60 * 60);
        let salt = network_salt(&dir, ahead).unwrap();
        let record = memory_file(&dir, &[3u8; 32]);
        std::fs::write(&record, b"{}").unwrap();
        std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).unwrap();
        let rotated = network_salt(&dir, now).expect("a future-dated salt is replaced");
        assert_ne!(rotated, salt);
        assert!(!record.exists(), "rotation removes the memory records");
        assert_eq!(network_salt(&dir, now).unwrap(), rotated);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn substituted_or_corrupt_salt_refuses_memory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "aegis-network-salt-bad-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let outside = std::env::temp_dir().join(format!(
            "aegis-network-salt-victim-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&outside).unwrap();
        let victim = outside.join("salt");
        std::fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("network-salt")).unwrap();
        assert!(network_salt(&dir, std::time::SystemTime::now()).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        let _ = std::fs::remove_file(dir.join("network-salt"));
        std::fs::write(dir.join("network-salt"), b"short").unwrap();
        std::fs::set_permissions(
            dir.join("network-salt"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(network_salt(&dir, std::time::SystemTime::now()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }
}
