//! Fixed L4 ingress. This module has no TLS configuration, key loading,
//! protocol inspection, DNS lookup or client-selected destination.
use crate::tcp_nodelay;
use aegis_core::own_fleet::{Fleet, ServerRole, Trust};
use anyhow::{ensure, Context};
use serde::Deserialize;
use std::{
    future::Future,
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc, watch, Semaphore},
    task::JoinSet,
    time::{Instant, MissedTickBehavior},
};

mod associations;
mod connections;
use associations::{Associations, Bounds};

/// Longest time a new UDP client may need for one round trip to the exit
/// before it can be replaced by another client.
const ASSOCIATION_GRACE: Duration = Duration::from_millis(500);

#[derive(clap::Args, Debug)]
pub struct Args {
    /// Owner-controlled TOML with an independent trust anchor and signed list.
    #[arg(long)]
    pub config: PathBuf,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_tcp_connections: usize,
    pub max_udp_associations: usize,
    pub idle_timeout_ms: u64,
    pub connect_timeout_ms: u64,
    /// TCP connections of one IPv4 address or IPv6 /64. Unset: a quarter of
    /// `max_tcp_connections`.
    pub max_tcp_connections_per_source: Option<usize>,
    /// UDP associations of one IPv4 /24 or IPv6 /64. Unset: a quarter of
    /// `max_udp_associations`.
    pub max_udp_associations_per_prefix: Option<usize>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_tcp_connections: 1024,
            max_udp_associations: 1024,
            idle_timeout_ms: 60_000,
            connect_timeout_ms: 10_000,
            max_tcp_connections_per_source: None,
            max_udp_associations_per_prefix: None,
        }
    }
}

impl Limits {
    fn validate(self) -> io::Result<Self> {
        if !(1..=16_384).contains(&self.max_tcp_connections)
            || !(1..=16_384).contains(&self.max_udp_associations)
            || !(1..=3_600_000).contains(&self.idle_timeout_ms)
            || !(1..=60_000).contains(&self.connect_timeout_ms)
            || !(1..=self.max_tcp_connections).contains(&self.tcp_per_source())
            || !(1..=self.max_udp_associations).contains(&self.udp_bounds().per_prefix)
        {
            return Err(io::Error::other("first-hop limits rejected"));
        }
        Ok(self)
    }

    fn idle(self) -> Duration {
        Duration::from_millis(self.idle_timeout_ms)
    }

    fn tcp_per_source(self) -> usize {
        self.max_tcp_connections_per_source
            .unwrap_or_else(|| (self.max_tcp_connections / 4).max(1))
    }

    fn udp_bounds(self) -> Bounds {
        Bounds {
            capacity: self.max_udp_associations,
            per_prefix: self
                .max_udp_associations_per_prefix
                .unwrap_or_else(|| (self.max_udp_associations / 4).max(1)),
            grace: ASSOCIATION_GRACE.min(self.idle() / 2),
            stale: self.idle() / 2,
        }
    }
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Service {
    #[default]
    Relay,
    Enrollment,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    manifest: PathBuf,
    fleet_id: String,
    signing_key: String,
    #[serde(default)]
    mldsa65_key: Option<String>,
    device_ca_sha256: String,
    server_id: String,
    #[serde(default)]
    service: Service,
    #[serde(default = "default_listen")]
    listen: SocketAddr,
    #[serde(default)]
    limits: Limits,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 443))
}

fn now() -> io::Result<u64> {
    aegis_core::secure_channel::registry::unix_now()
        .map_err(|_| io::Error::other("first-hop clock unavailable"))
}

pub async fn run(args: &Args) -> anyhow::Result<()> {
    // Do all trust and file admission before opening either listener. Errors
    // deliberately omit file contents, addresses and dependency error strings.
    let loaded = load(args).context("first-hop configuration rejected")?;
    let forwarder = Forwarder::bind_service(
        &loaded.0,
        &loaded.1.server_id,
        loaded.1.listen,
        loaded.1.limits,
        now()?,
        loaded.1.service,
    )
    .await
    .map_err(|_| anyhow::anyhow!("first-hop listener rejected"))?;
    tracing::info!("first-hop forwarding started");
    forwarder
        .run(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|_| anyhow::anyhow!("first-hop forwarding stopped"))
}

fn load(args: &Args) -> anyhow::Result<(Fleet, Config)> {
    let result = (|| -> anyhow::Result<_> {
        aegis_core::secret_file::trusted_read_parent(&args.config)?;
        let bytes = aegis_core::secret_file::read_config(&args.config, 16 * 1024)?;
        let mut cfg: Config = toml::from_str(std::str::from_utf8(&bytes)?)?;
        let key = hex::decode(&cfg.signing_key)?;
        let signing_key = key.try_into().map_err(|_| anyhow::anyhow!("invalid key"))?;
        ensure!(hex::encode(signing_key) == cfg.signing_key, "invalid key");
        if cfg.manifest.is_relative() {
            cfg.manifest = args
                .config
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join(&cfg.manifest);
        }
        let document = crate::own_fleet::document(&cfg.manifest)?;
        let fleet = Trust {
            fleet_id: cfg.fleet_id.clone(),
            signing_key,
            mldsa65_key: cfg
                .mldsa65_key
                .as_deref()
                .map(aegis_core::own_fleet::mldsa65_key_from_hex)
                .transpose()?,
            device_ca_sha256: cfg.device_ca_sha256.clone(),
        }
        .verify(&document, now()?, None)?;
        cfg.limits.validate()?;
        Ok((fleet, cfg))
    })();
    result.map_err(|_| anyhow::anyhow!("first-hop configuration unavailable or invalid"))
}

/// Constructible only from a verified Fleet. The destination is derived once
/// from the signed link; incoming bytes can never change it. Fleet expiry
/// closes listeners and all in-flight associations, requiring a fresh restart.
pub struct Forwarder {
    tcp: TcpListener,
    udp: Arc<UdpSocket>,
    upstream: SocketAddr,
    limits: Limits,
    expires: u64,
    admitted_at: u64,
}

impl Forwarder {
    pub async fn bind(
        fleet: &Fleet,
        id: &str,
        listen: SocketAddr,
        limits: Limits,
        clock: u64,
    ) -> io::Result<Self> {
        Self::bind_service(fleet, id, listen, limits, clock, Service::Relay).await
    }

    async fn bind_service(
        fleet: &Fleet,
        id: &str,
        listen: SocketAddr,
        limits: Limits,
        clock: u64,
        service: Service,
    ) -> io::Result<Self> {
        let limits = limits.validate()?;
        let ingress = fleet
            .servers()
            .iter()
            .find(|server| server.id == id)
            .ok_or_else(|| io::Error::other("first-hop member missing"))?;
        let ServerRole::FirstHop { next_server_id } = &ingress.role else {
            return Err(io::Error::other("first-hop role required"));
        };
        // connection_server also validates lifetime and monotonic checkpoint.
        fleet
            .connection_server(id, clock)
            .map_err(|_| io::Error::other("first-hop fleet rejected"))?;
        let target = fleet
            .servers()
            .iter()
            .find(|server| server.id == *next_server_id)
            .ok_or_else(|| io::Error::other("first-hop target missing"))?;
        let inventory = aegis_core::own_fleet::network::Inventory::from_fleet(
            fleet,
            clock,
            &[aegis_core::own_fleet::network::Protocol::Tcp],
        )
        .map_err(|_| io::Error::other("first-hop signed generation required"))?;
        let tcp = TcpListener::bind(listen).await?;
        let udp = UdpSocket::bind(tcp.local_addr()?).await?;
        // The local bind may differ from a public NAT address. Never accept a
        // configuration which loops directly back into this same listener.
        let upstream = match service {
            Service::Relay => target.relay,
            Service::Enrollment => target.enrollment,
        };
        if upstream == tcp.local_addr()? {
            return Err(io::Error::other("first-hop loop rejected"));
        }
        Ok(Self {
            tcp,
            udp: Arc::new(udp),
            upstream,
            limits,
            expires: inventory.expires_at(),
            admitted_at: clock,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }

    pub async fn run(self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        let mut tasks: JoinSet<Option<(SocketAddr, u64)>> = JoinSet::new();
        let permits = Arc::new(Semaphore::new(self.limits.max_tcp_connections));
        let sources = connections::SourceConnections::new(self.limits.tcp_per_source());
        let mut associations: Associations<UdpClient> = Associations::new(self.limits.udp_bounds());
        let mut buffer = vec![0; 65_535];
        let mut clock = self.admitted_at;
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let deadline = tokio::time::sleep(Duration::from_secs(self.expires - clock));
        tokio::pin!(shutdown, deadline);
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break,
                _ = &mut deadline => return Err(io::Error::other("first-hop fleet expired")),
                _ = tick.tick() => {
                    let next = now()?;
                    if next < clock || next >= self.expires { return Err(io::Error::other("first-hop fleet expired")); }
                    clock = next;
                }
                Some(done) = tasks.join_next(), if !tasks.is_empty() => {
                    if let Ok(Some((peer, generation))) = done {
                        associations.remove(peer, generation);
                    }
                }
                accepted = self.tcp.accept() => {
                    let (client, peer) = accepted?;
                    let Some(source) = sources.try_acquire(peer.ip()) else { continue; };
                    if let Ok(permit) = permits.clone().try_acquire_owned() {
                        if tcp_nodelay::prepare(&client).is_err() {
                            continue;
                        }
                        let upstream = self.upstream;
                        let limits = self.limits;
                        tasks.spawn(async move {
                            let _held = (permit, source);
                            let _ = tcp_session(client, upstream, limits).await;
                            None
                        });
                    }
                }
                received = self.udp.recv_from(&mut buffer) => {
                    let (size, peer) = received?;
                    self.forward_datagram(peer, &buffer[..size], &mut associations, &mut tasks);
                }
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        Ok(())
    }

    /// Hand one client datagram to its session, starting one for a new
    /// client that the table admits.
    fn forward_datagram(
        &self,
        peer: SocketAddr,
        datagram: &[u8],
        associations: &mut Associations<UdpClient>,
        tasks: &mut JoinSet<Option<(SocketAddr, u64)>>,
    ) {
        let now = Instant::now();
        if let Some(client) = associations.touch(peer, now, UdpClient::answered) {
            let _ = client.outbound.try_send(datagram.to_vec());
            return;
        }
        let (outbound, receiver) = mpsc::channel(8);
        let answered = Arc::new(AtomicBool::new(false));
        let client = UdpClient {
            outbound: outbound.clone(),
            answered: answered.clone(),
        };
        let Some(generation) = associations.insert(peer, client, now) else {
            return;
        };
        let _ = outbound.try_send(datagram.to_vec());
        let (listener, upstream, limits) = (self.udp.clone(), self.upstream, self.limits);
        tasks.spawn(async move {
            let _ = udp_session(listener, upstream, peer, receiver, &answered, limits).await;
            Some((peer, generation))
        });
    }
}

/// What the ingress loop keeps of one UDP client. Dropping it ends the
/// client's session.
struct UdpClient {
    outbound: mpsc::Sender<Vec<u8>>,
    /// The session has sent this client a reply.
    answered: Arc<AtomicBool>,
}

impl UdpClient {
    fn answered(&self) -> bool {
        self.answered.load(Ordering::Relaxed)
    }
}

async fn tcp_session(client: TcpStream, upstream: SocketAddr, limits: Limits) -> io::Result<()> {
    let target = tokio::time::timeout(
        Duration::from_millis(limits.connect_timeout_ms),
        tcp_nodelay::connect(upstream),
    )
    .await??;
    let (client_read, client_write) = client.into_split();
    let (target_read, target_write) = target.into_split();
    let (activity, mut changed) = watch::channel(Instant::now());
    let transfer = async {
        tokio::try_join!(
            pump(client_read, target_write, &activity),
            pump(target_read, client_write, &activity)
        )?;
        Ok(())
    };
    let idle = async {
        loop {
            let deadline = *changed.borrow_and_update() + limits.idle();
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => return Err(io::Error::new(io::ErrorKind::TimedOut, "first-hop idle")),
                result = changed.changed() => { if result.is_err() { return Ok(()); } }
            }
        }
    };
    tokio::select! { result = transfer => result, result = idle => result }
}

async fn pump(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    activity: &watch::Sender<Instant>,
) -> io::Result<()> {
    let mut buffer = [0; 16 * 1024];
    loop {
        let size = reader.read(&mut buffer).await?;
        if size == 0 {
            return writer.shutdown().await;
        }
        activity.send_replace(Instant::now());
        writer.write_all(&buffer[..size]).await?;
        activity.send_replace(Instant::now());
    }
}

async fn udp_session(
    listener: Arc<UdpSocket>,
    upstream: SocketAddr,
    peer: SocketAddr,
    mut outbound: mpsc::Receiver<Vec<u8>>,
    answered: &AtomicBool,
    limits: Limits,
) -> io::Result<()> {
    let bind = if upstream.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(upstream).await?;
    let mut buffer = vec![0; 65_535];
    let mut deadline = Instant::now() + limits.idle();
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => return Ok(()),
            bytes = outbound.recv() => {
                // The association was replaced by another client's.
                let Some(bytes) = bytes else { return Ok(()); };
                tokio::time::timeout_at(deadline, socket.send(&bytes)).await??;
            }
            received = socket.recv(&mut buffer) => {
                let size = received?;
                tokio::time::timeout_at(deadline, listener.send_to(&buffer[..size], peer)).await??;
                answered.store(true, Ordering::Relaxed);
            }
        }
        deadline = Instant::now() + limits.idle();
    }
}
