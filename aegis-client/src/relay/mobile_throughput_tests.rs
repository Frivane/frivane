/// The phone's own path: a Linux tun, the shared packet engine with the
/// Android limits (128 flows, five-minute idle, MTU 1280, smoltcp sockets),
/// and `run_relay_tunnel` behind it. Needs root in the lab guest.
mod engine_path {
    use std::io;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    pub(super) const PREFIX: &str = "198.51.100.0/24";
    pub(super) const TARGET: &str = "198.51.100.4";
    const IFNAME: &str = "mlat0";

    pub(super) struct TunIo(crate::ingress::wide::tun_smoltcp::TunDevice);

    impl aegis_client::packet_engine_io::PacketIo for TunIo {
        fn receive(&mut self) -> io::Result<Option<Vec<u8>>> {
            let mut buffer = vec![0u8; 2048];
            loop {
                let n = unsafe {
                    libc::read(self.0.raw_fd(), buffer.as_mut_ptr().cast(), buffer.len())
                };
                if n > 0 {
                    buffer.truncate(n as usize);
                    return Ok(Some(buffer));
                }
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                let error = io::Error::last_os_error();
                match error.kind() {
                    io::ErrorKind::WouldBlock => return Ok(None),
                    io::ErrorKind::Interrupted => continue,
                    _ => return Err(error),
                }
            }
        }

        fn send(&mut self, packet: &[u8]) -> io::Result<()> {
            loop {
                let n =
                    unsafe { libc::write(self.0.raw_fd(), packet.as_ptr().cast(), packet.len()) };
                if n >= 0 {
                    return Ok(());
                }
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }

    struct Services {
        far: String,
    }

    impl aegis_client::packet_engine::services::EventSink for Services {
        fn emit(
            &self,
            _: &'static str,
            _: aegis_client::packet_engine::services::EngineEvent,
            _: &'static str,
            _: serde_json::Value,
        ) {
        }
    }

    impl aegis_client::packet_engine::services::RelayServices for Services {
        fn dns_ipv4_only(&self, _: std::net::IpAddr) -> bool {
            true
        }
        fn tcp<'a>(
            &'a self,
            local: tokio::net::TcpStream,
            settings: &'a aegis_core::RelaySettings,
            _host: String,
            port: u16,
        ) -> aegis_client::packet_engine::services::RelayWork<'a, ()> {
            let far = self.far.clone();
            Box::pin(crate::relay::secure::reuse_outer_scope(
                crate::relay::run_relay_tunnel(local, settings, far, port, None, None, None),
            ))
        }
        fn udp_once<'a>(
            &'a self,
            _: &'a aegis_core::RelaySettings,
            _: aegis_client::relay_runtime_types::ConnectTarget,
            _: &'a [u8],
        ) -> aegis_client::packet_engine::services::RelayWork<'a, Vec<u8>> {
            Box::pin(async { anyhow::bail!("the throughput stand sends no UDP") })
        }
        fn udp_flow<'a>(
            &'a self,
            _: &'a aegis_core::RelaySettings,
            _: &'a str,
            _: u16,
            _: tokio::sync::mpsc::Receiver<Vec<u8>>,
            _: tokio::sync::mpsc::Sender<aegis_client::relay_runtime_types::UdpPacket>,
        ) -> aegis_client::packet_engine::services::RelayWork<'a, ()> {
            Box::pin(async { anyhow::bail!("the throughput stand sends no UDP") })
        }
    }

    fn ip(args: &[&str]) -> io::Result<()> {
        let status = std::process::Command::new("ip").args(args).status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!("ip {args:?} failed")))
        }
    }

    pub(super) struct Engine {
        stop: Arc<AtomicBool>,
        thread: Option<
            std::thread::JoinHandle<io::Result<aegis_client::packet_engine_io::TunnelStats>>,
        >,
    }

    impl Drop for Engine {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Release);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    pub(super) fn start(settings: aegis_core::RelaySettings, far: &str) -> io::Result<Engine> {
        let tun = crate::ingress::wide::tun_smoltcp::TunDevice::open(IFNAME)?;
        ip(&["addr", "add", "198.19.255.1/32", "dev", IFNAME])?;
        ip(&["link", "set", IFNAME, "mtu", "1280", "up"])?;
        ip(&["route", "add", PREFIX, "dev", IFNAME, "src", "198.19.255.1"])?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let services = Arc::new(Services {
            far: far.to_owned(),
        });
        let thread = std::thread::spawn(move || {
            let mut io = TunIo(tun);
            aegis_client::packet_engine::run_ready_with_services(
                &mut io,
                settings,
                services,
                flag,
                128,
                aegis_client::packet_engine::engine::ANDROID_FLOW_IDLE,
                1280,
                "127.0.0.1:9".parse().unwrap(),
                || {},
            )
        });
        Ok(Engine {
            stop,
            thread: Some(thread),
        })
    }
}

type Session = tokio::task::JoinHandle<anyhow::Result<()>>;

/// The app's connection on one path: straight to the shaped origin, through
/// the carrier from a loopback pair, or into the tun.
async fn open_path(
    path: &'static str,
    settings: RelaySettings,
    direct: String,
    far: String,
) -> anyhow::Result<(TcpStream, Option<Session>)> {
    match path {
        "direct" => {
            let stream = TcpStream::connect((direct.as_str(), TARGET_PORT)).await?;
            stream.set_nodelay(true)?;
            Ok((stream, None))
        }
        "engine" => {
            let stream = TcpStream::connect((engine_path::TARGET, TARGET_PORT)).await?;
            stream.set_nodelay(true)?;
            Ok((stream, None))
        }
        _ => {
            let pair = TcpListener::bind("127.0.0.1:0").await?;
            let app = TcpStream::connect(pair.local_addr()?).await?;
            app.set_nodelay(true)?;
            let (local, _) = pair.accept().await?;
            let session = tokio::spawn(super::secure::reuse_outer_scope(async move {
                super::run_relay_tunnel(local, &settings, far, TARGET_PORT, None, None, None).await
            }));
            Ok((app, Some(session)))
        }
    }
}

/// Per-connection throughput, with connection setup excluded: one download,
/// one upload and four parallel downloads (a speed test), each without the
/// VPN, through the carrier from a loopback pair, and through the packet
/// engine on a tun (`AEGIS_LAT_ENGINE=1`, root).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "mobile throughput stand; needs a shaped lab loopback"]
async fn mobile_throughput_stand() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let profile = env_or("AEGIS_LAT_PROFILE", "unshaped");
    let relay_ip = env_or("AEGIS_LAT_RELAY_IP", "127.0.0.2");
    let direct = env_or("AEGIS_LAT_DIRECT_IP", "127.0.0.3");
    let far = env_or("AEGIS_LAT_FAR_IP", "127.0.0.4");
    let down = env_num("AEGIS_LAT_DOWN_MIB", 16) as usize * 1024 * 1024;
    let up = env_num("AEGIS_LAT_UP_MIB", 8) as usize * 1024 * 1024;
    let fixture = IdentityFixture::with_timeouts(5_000, 60_000).unwrap();
    let (relay, _relay_task) = start_relay(&fixture, &relay_ip, false).await;
    let settings = android_settings(&fixture, relay);
    let site = Arc::new(start_site(&direct, &far).await);
    let engine = if std::env::var_os("AEGIS_LAT_ENGINE").is_some() {
        Some(engine_path::start(settings.clone(), &far).expect("tun engine"))
    } else {
        None
    };
    // Warm the carrier so every measured connection is a warm one.
    let _ = timed(tunnel_fetch(&site, &settings, &far, SMALL_OBJECT)).await;

    let mut paths: Vec<&'static str> = vec!["direct", "carrier"];
    if engine.is_some() {
        paths.push("engine");
    }
    for path in paths {
        // Download.
        let started = Instant::now();
        let result = async {
            let (stream, _session) =
                open_path(path, settings.clone(), direct.clone(), far.clone()).await?;
            fetch(&site, stream, down, started).await
        };
        let line = match tokio::time::timeout(Duration::from_secs(300), result).await {
            Ok(Ok((first, total))) => format!(
                "setup_ms={} mbit_s={:.2}",
                ms(first),
                rate(down, total.saturating_sub(first))
            ),
            Ok(Err(error)) => format!("err={error:#}"),
            Err(_) => "err=timeout".into(),
        };
        println!("mobile_latency profile={profile} metric=down_{path} bytes={down} {line}");
        // Upload.
        let result = async {
            let (stream, _session) =
                open_path(path, settings.clone(), direct.clone(), far.clone()).await?;
            put(&site, stream, up).await
        };
        let line = match tokio::time::timeout(Duration::from_secs(300), result).await {
            Ok(Ok(elapsed)) => format!("mbit_s={:.2}", rate(up, elapsed)),
            Ok(Err(error)) => format!("err={error:#}"),
            Err(_) => "err=timeout".into(),
        };
        println!("mobile_latency profile={profile} metric=up_{path} bytes={up} {line}");
        // Four parallel downloads, a speed test's shape.
        let each = down / 4;
        let started = Instant::now();
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let site = site.clone();
            let settings = settings.clone();
            let direct = direct.clone();
            let far = far.clone();
            tasks.push(tokio::spawn(async move {
                let started = Instant::now();
                let (stream, _session) = open_path(path, settings, direct, far).await?;
                fetch(&site, stream, each, started).await
            }));
        }
        let mut ok = 0;
        for task in tasks {
            if matches!(task.await, Ok(Ok(_))) {
                ok += 1;
            }
        }
        println!(
            "mobile_latency profile={profile} metric=par4_{path} bytes={} ok={ok} mbit_s={:.2}",
            each * 4,
            rate(each * ok, started.elapsed())
        );
    }
    drop(engine);
    drop(fixture);
}
