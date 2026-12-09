use super::*;

/// How one engine attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attempt {
    /// The user stopped the session.
    Stopped,
    /// A device refusal ends the session and releases the interface.
    Refused(&'static str),
    /// No authenticated startup ACK. This says nothing about device policy.
    Unconfirmed,
    /// Renewal, a network change or a settings change asked for a new
    /// engine. Reconnect at once.
    Bounced,
    /// The relay side ended or failed after `ran`. Reconnect with backoff.
    Failed { ran: Duration },
    /// The interface itself is gone. Only the shell can build a new one.
    Lost,
    /// The identity or the transport choice cannot be used right now. The
    /// interface stays up and passes nothing (fail closed) while the
    /// session retries; the screen shows `code`.
    Held(&'static str),
}

/// Stops and joins the RTT probe on every exit, including an unwinding one.
struct Probe {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Backoff after a relay failure: 1 s, doubling to 30 s. An attempt that
/// stayed up longer than a minute starts again from 1 s.
fn next_failure_delay(delay: Duration, ran: Duration) -> (Duration, Duration) {
    let wait = if ran > Duration::from_secs(60) {
        Duration::from_secs(1)
    } else {
        delay
    };
    (wait, (wait * 2).min(Duration::from_secs(30)))
}

/// Backoff while held: 5 s, doubling to 60 s.
fn next_hold_delay(delay: Duration) -> Duration {
    (delay * 2).min(Duration::from_secs(60))
}

pub(super) fn run_session(
    mut tun: Tun,
    root: PathBuf,
    user_stop: Arc<AtomicBool>,
    generation: u64,
) {
    diagnostic("tun_attached");
    let mut delay = Duration::from_secs(1);
    let mut hold = Duration::from_secs(5);
    let mut guard = crate::android_connection_guard::ConnectionGuard::default();
    while !user_stop.load(Ordering::Acquire) {
        // A panic is retried within the same confirmation budget. Never
        // leave the screen claiming protection after an endless restart.
        let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_attempt(&mut tun, &root, &user_stop, generation, &mut guard)
        }))
        .unwrap_or_else(|_panic| {
            diagnostic("engine_panic");
            Attempt::Unconfirmed
        });
        let current = GENERATION.load(Ordering::Acquire) == generation;
        RTT_MS.store(RTT_ABSENT, Ordering::Relaxed);
        match attempt {
            Attempt::Stopped => break,
            Attempt::Refused(code) => {
                if current {
                    set_code(code);
                }
                user_stop.store(true, Ordering::Release);
                break;
            }
            Attempt::Unconfirmed => {
                if guard.unconfirmed() {
                    if current {
                        set_code("connection_unconfirmed");
                    }
                    user_stop.store(true, Ordering::Release);
                    break;
                }
                if current {
                    set_code("reconnecting");
                }
                let (wait, next) = next_failure_delay(delay, Duration::ZERO);
                wait_stop(&user_stop, wait);
                delay = next;
            }
            Attempt::Bounced => {
                if current {
                    set_code("connecting");
                }
                delay = Duration::from_secs(1);
                hold = Duration::from_secs(5);
            }
            Attempt::Failed { ran } => {
                if current {
                    set_code("reconnecting");
                }
                hold = Duration::from_secs(5);
                let (wait, next) = next_failure_delay(delay, ran);
                wait_stop(&user_stop, wait);
                delay = next;
            }
            Attempt::Lost => {
                diagnostic("tun_lost");
                user_stop.store(true, Ordering::Release);
                break;
            }
            Attempt::Held(code) => {
                if current {
                    diagnostic(code);
                    set_code(code);
                }
                wait_stop(&user_stop, hold);
                hold = next_hold_delay(hold);
            }
        }
    }
    drop(tun);
    if GENERATION.load(Ordering::Acquire) == generation {
        set_running(false);
        let code = lock(&STATUS).code;
        if matches!(
            code,
            "connecting" | "reconnecting" | "connected" | "identity_unreadable" | "tunnel_failed"
        ) {
            let enrolled = identity_present(&root);
            set_code(if enrolled {
                "disconnected"
            } else {
                "need_invite"
            });
        }
    }
}

/// Settings are read under the renewal gate, so a renewal that is rewriting
/// the certificate cannot hand the engine half a file.
fn load_settings_gated(root: &Path) -> Result<RelaySettings, ()> {
    let _gate = lock(&RENEW_GATE);
    load_settings(root)
}

fn run_attempt(
    tun: &mut Tun,
    root: &Path,
    user_stop: &AtomicBool,
    generation: u64,
    guard: &mut crate::android_connection_guard::ConnectionGuard,
) -> Attempt {
    let engine_stop = Arc::new(AtomicBool::new(false));
    *lock(&ENGINE_STOP) = Some(engine_stop.clone());
    if user_stop.load(Ordering::Acquire) {
        return Attempt::Stopped;
    }
    let (settings, authorization) = match prepare_attempt(root, user_stop, generation, &engine_stop)
    {
        Ok(prepared) => prepared,
        Err(attempt) => return attempt,
    };
    guard.confirmed();
    tun.authorization = Some(authorization.clone());
    let probe_stop = Arc::new(AtomicBool::new(false));
    let probe_settings = settings.clone();
    let probe_flag = probe_stop.clone();
    let _probe = Probe {
        stop: probe_stop,
        thread: thread::Builder::new()
            .name("aegis-android-rtt".into())
            .spawn(move || probe_loop(probe_settings, probe_flag, generation))
            .ok(),
    };
    let started = Instant::now();
    let outcome = run_ready_with_services(
        tun,
        settings,
        Arc::new(AndroidRelay(authorization.clone())),
        engine_stop.clone(),
        128,
        crate::packet_engine::engine::ANDROID_FLOW_IDLE,
        1280,
        dns_upstream(root),
        || diagnostic("tun_loop"),
    );
    if user_stop.load(Ordering::Acquire) {
        return Attempt::Stopped;
    }
    if let Some(reason) = authorization.reason() {
        return Attempt::Refused(reason.code());
    }
    if tun.lost {
        return Attempt::Lost;
    }
    if engine_stop.load(Ordering::Acquire) {
        return Attempt::Bounced;
    }
    let kind = outcome
        .as_ref()
        .err()
        .map(|error| format!("{:?}", error.kind()))
        .unwrap_or_else(|| "end".into());
    diagnostic(&format!("tunnel_stopped {kind}"));
    Attempt::Failed {
        ran: started.elapsed(),
    }
}

fn prepare_attempt(
    root: &Path,
    user_stop: &AtomicBool,
    generation: u64,
    engine_stop: &Arc<AtomicBool>,
) -> Result<(RelaySettings, Arc<authorization::Authorization>), Attempt> {
    if let Err(reason) = certificate::check(root) {
        return Err(Attempt::Refused(reason.code()));
    }
    let Ok(before) = load_settings_gated(root) else {
        return Err(Attempt::Held("identity_unreadable"));
    };
    let renew = renew_if_due(root);
    set_renew(renew);
    if let Err(reason) = certificate::check(root) {
        return Err(Attempt::Refused(reason.code()));
    }
    let settings = load_settings_gated(root).unwrap_or(before);
    let actual = match apply_transport(&settings, read_transport(root)) {
        Ok(actual) => actual,
        Err(error) => {
            diagnostic(error);
            return Err(Attempt::Held("tunnel_failed"));
        }
    };
    lock(&STATUS).actual = actual;
    *lock(&RELAY) = relay_label(root);
    if user_stop.load(Ordering::Acquire) {
        return Err(Attempt::Stopped);
    }
    if engine_stop.load(Ordering::Acquire) {
        return Err(Attempt::Bounced);
    }
    if GENERATION.load(Ordering::Acquire) == generation {
        set_code("connecting");
    }
    let expected = match certificate::expectation(root) {
        Ok(expected) => expected,
        Err(_) => return Err(Attempt::Refused("certificate_invalid")),
    };
    let authorization = Arc::new(
        authorization::Authorization::new(engine_stop.clone(), expected.not_after_unix_secs)
            .with_persistence(root, &expected.certificate_sha256),
    );
    let confirmed = block_on(async {
        tokio::time::timeout(
            crate::android_connection_guard::ACK_TIMEOUT,
            crate::relay::policy_ack(&settings, &expected),
        )
        .await
        .map_err(anyhow::Error::from)?
    });
    authorization.observe(&confirmed);
    if let Some(reason) = authorization.reason() {
        return Err(Attempt::Refused(reason.code()));
    }
    if confirmed.is_err() {
        return Err(Attempt::Unconfirmed);
    }
    if user_stop.load(Ordering::Acquire) {
        return Err(Attempt::Stopped);
    }
    promote_connected();
    Ok((settings, authorization))
}

fn wait_stop(stop: &AtomicBool, total: Duration) {
    let steps = total.as_millis() / 100;
    for _ in 0..steps.max(1) {
        if stop.load(Ordering::Acquire) {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

pub(super) fn renew_watch(root: PathBuf, user_stop: Arc<AtomicBool>) {
    while !user_stop.load(Ordering::Acquire) {
        for _ in 0..1500 {
            if user_stop.load(Ordering::Acquire) {
                return;
            }
            thread::sleep(Duration::from_millis(200));
        }
        let renew = renew_if_due(&root);
        set_renew(renew);
        if renew == "updated" {
            if let Some(engine) = lock(&ENGINE_STOP).clone() {
                engine.store(true, Ordering::Release);
            }
        }
    }
}

pub(super) fn renew_if_due(root: &Path) -> &'static str {
    let _gate = lock(&RENEW_GATE);
    let cert = root.join("identity").join("device.pem");
    let before = stamp(&cert);
    let renew_args = RenewArgs {
        identity_dir: root.join("identity"),
        bundle_dir: root.join("bundle"),
        if_due: true,
    };
    let renewed = device_enrollment::renew(&renew_args);
    let renew = match block_on(renewed) {
        Ok(()) => {
            if stamp(&cert) != before && stamp(&cert).is_some() {
                "updated"
            } else {
                "not_due"
            }
        }
        Err(_error) => {
            diagnostic("renew failed");
            "failed"
        }
    };
    certificate::renewed(root);
    diagnostic(&format!("renew {renew}"));
    renew
}

fn dns_upstream(root: &Path) -> SocketAddr {
    invitation_resolver(root)
        .or_else(system_resolver)
        .unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 9)))
}

fn invitation_resolver(root: &Path) -> Option<SocketAddr> {
    let bytes = fs::read(root.join("bundle").join("bundle.json")).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    crate::android_routes::bundle_dns_upstream(&value)
}

fn system_resolver() -> Option<SocketAddr> {
    unsafe extern "C" {
        fn __system_property_get(name: *const libc::c_char, value: *mut libc::c_char) -> i32;
    }
    let name = c"net.dns1";
    let mut buf = [0u8; 92];
    let size = unsafe { __system_property_get(name.as_ptr(), buf.as_mut_ptr().cast()) };
    if size <= 0 {
        return None;
    }
    let end = buf.iter().position(|byte| *byte == 0).unwrap_or(buf.len());
    let text = std::str::from_utf8(&buf[..end]).ok()?;
    let ip: IpAddr = text.parse().ok()?;
    if ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    Some(SocketAddr::new(ip, 53))
}

fn load_settings(root: &Path) -> Result<RelaySettings, ()> {
    let bundle = root.join("bundle");
    let identity = root.join("identity");
    // The pin check stays here. OnlineProfile::carrier() is the enrollment
    // authority, not the traffic relay.
    if OnlineProfile::load(&bundle, &identity).is_err() {
        diagnostic("profile_unreadable");
        return Err(());
    }
    // policy_settings reads ca.pem and inner-ca.pem from a directory that
    // is not the public bundle and not the identity directory.
    let config = root.join("config");
    if fs::create_dir_all(&config).is_err() {
        diagnostic("trust_unreadable");
        return Err(());
    }
    for (source, name) in [("outer-ca.pem", "ca.pem"), ("inner-ca.pem", "inner-ca.pem")] {
        if fs::copy(bundle.join(source), config.join(name)).is_err() {
            diagnostic("trust_unreadable");
            return Err(());
        }
    }
    let public = match crate::device_bundle_profile::load(&bundle) {
        Ok(profile) => profile,
        Err(_error) => {
            diagnostic("profile_unreadable");
            return Err(());
        }
    };
    match crate::device_bundle_profile::settings(&public, &identity, &config) {
        Ok(settings) => Ok(settings.relay),
        Err(_error) => {
            diagnostic("profile_unreadable");
            Err(())
        }
    }
}

pub(super) fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("android enrollment runtime")
        .block_on(future)
}

pub(super) fn enroll_class(error: &anyhow::Error) -> &'static str {
    let text = format!("{error:#}").to_ascii_lowercase();
    if text.contains("reject") || text.contains("expired") || text.contains("consumed") {
        "enroll_invitation_rejected"
    } else if text.contains("timed out")
        || text.contains("connection refused")
        || text.contains("unreachable")
        || text.contains("network")
        || text.contains("handshake")
    {
        "enroll_unreachable"
    } else if text.contains("ancestry")
        || text.contains("directory")
        || text.contains("permission")
        || text.contains("operator")
        || text.contains("untrusted")
    {
        "enroll_local_storage"
    } else {
        "enroll_failed"
    }
}

pub(super) struct Tun {
    pub(super) file: File,
    /// The interface itself failed (EOF or a read/write error other than
    /// "try again"). Reconnecting the relay cannot repair that; the shell
    /// has to build a new interface.
    pub(super) lost: bool,
    pub(super) authorization: Option<Arc<authorization::Authorization>>,
}

impl PacketIo for Tun {
    fn receive(&mut self) -> io::Result<Option<Vec<u8>>> {
        if let Some(auth) = &self.authorization {
            auth.check()
                .map_err(|reason| io::Error::new(io::ErrorKind::PermissionDenied, reason))?;
        }
        let mut buffer = vec![0u8; 2048];
        loop {
            match self.file.read(&mut buffer) {
                Ok(0) => {
                    self.lost = true;
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "tun closed"));
                }
                Ok(size) => {
                    UP_BYTES.fetch_add(size as u64, Ordering::Relaxed);
                    buffer.truncate(size);
                    return Ok(Some(buffer));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    self.lost = true;
                    return Err(error);
                }
            }
        }
    }

    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        if let Some(auth) = &self.authorization {
            auth.check()
                .map_err(|reason| io::Error::new(io::ErrorKind::PermissionDenied, reason))?;
        }
        let mut sent = 0;
        while sent < packet.len() {
            match self.file.write(&packet[sent..]) {
                Ok(0) => {
                    self.lost = true;
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "tun closed"));
                }
                Ok(size) => {
                    DOWN_BYTES.fetch_add(size as u64, Ordering::Relaxed);
                    sent += size;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                // The engine drops a packet on these two; the interface is fine.
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.raw_os_error() == Some(libc::ECONNREFUSED) =>
                {
                    return Err(error)
                }
                Err(error) => {
                    self.lost = true;
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    fn idle_wait(&self) -> Option<Duration> {
        Some(TUN_IDLE_WAIT)
    }

    fn wait(&mut self, timeout: Duration, bridges: &[&std::net::TcpStream]) {
        wait_readable(self.file.as_raw_fd(), bridges, timeout);
    }
}

/// The longest pass a quiet tunnel waits for. A packet from an app or a TCP
/// byte from the relay ends the wait at once; only a UDP reply that arrives
/// after two quiet seconds can wait up to this long.
const TUN_IDLE_WAIT: Duration = Duration::from_millis(25);

/// `poll(2)` on the tun fd and the relay bridges. A pass never takes less
/// than the old 1 ms: a bridge that stays readable (a relay EOF the pump
/// already saw) must not turn the wait into a spin, and a failed poll falls
/// back to that pass.
fn wait_readable(tun: i32, bridges: &[&std::net::TcpStream], timeout: Duration) {
    let started = Instant::now();
    poll_readable(tun, bridges, timeout);
    let floor = Duration::from_millis(1);
    let spent = started.elapsed();
    if spent < floor {
        thread::sleep(floor - spent);
    }
}

fn poll_readable(tun: i32, bridges: &[&std::net::TcpStream], timeout: Duration) {
    let mut fds = Vec::with_capacity(bridges.len() + 1);
    fds.push(libc::pollfd {
        fd: tun,
        events: libc::POLLIN,
        revents: 0,
    });
    for bridge in bridges {
        fds.push(libc::pollfd {
            fd: bridge.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
    }
    let millis = timeout.as_millis().clamp(1, 1000) as libc::c_int;
    // A negative result (EINTR, ENOMEM) ends the wait; the 1 ms floor applies.
    let _ = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
}

pub(super) fn set_nonblocking(file: &File) -> io::Result<()> {
    let fd = file.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let updated = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if updated < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
