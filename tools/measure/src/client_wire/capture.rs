//! Receiver for the same raw TLS record / u16BE UDP framing as the Chrome tool.
//! Invoked only by PID1 inside the existing rootless guardian/private root.
use super::capture_format::{Capture, Ledger};
use super::common::{json, need, read, sha, write_json, Result};
use super::plan::{self, Build, Go, Plan, Target};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Owned(Child);
struct Received {
    raw: Vec<u8>,
    times_ms: Vec<u64>,
    ended_ms: u64,
    peer: SocketAddr,
    window_ms: u64,
}
impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn log(name: &str) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(Path::new("/output").join(name))
}

fn process_image(pid: u32, expected: &std::fs::Metadata) -> Result<u64> {
    let image = std::fs::metadata(format!("/proc/{pid}/exe"))?;
    need(
        (image.dev(), image.ino()) == (expected.dev(), expected.ino()),
        "actor_kernel_image",
    )?;
    let status = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let tail = status
        .rsplit_once(") ")
        .ok_or_else(|| io::Error::other("proc_stat"))?
        .1;
    tail.split_whitespace()
        .nth(19)
        .ok_or_else(|| io::Error::other("proc_start"))?
        .parse()
        .map_err(|_| io::Error::other("proc_start"))
}

pub fn worker(plan: &Plan, pin: &str, go_path: &Path, go_pin: &str) -> Result<()> {
    // SAFETY: process identity queries take no pointers and cannot mutate state.
    need(
        unsafe { libc::getpid() == 1 && libc::geteuid() != 0 },
        "private_nonroot_pid1",
    )?;
    let target: Target = json(&plan.target.inside("/inputs/target").bytes(16384)?)?;
    let build: Build = json(&plan.build.inside("/inputs/build").bytes(16384)?)?;
    let go_raw = read(go_path, 16384)?;
    need(sha(&go_raw) == go_pin, "worker_go_digest")?;
    let go: Go = json(&go_raw)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    plan::validate(plan, &target, &build, &go, pin, now)?;
    let status = std::fs::read_to_string("/proc/self/status")?;
    need(
        std::fs::read_to_string("/proc/self/attr/current")?.trim() == plan.apparmor_label,
        "observer_apparmor",
    )?;
    need(
        status
            .lines()
            .any(|l| l.split_whitespace().collect::<Vec<_>>() == ["NoNewPrivs:", "1"]),
        "no_new_privs",
    )?;
    let client = plan.client.inside("/inputs/client");
    super::executable(&client)?;
    super::executable(&plan.observer.inside("/inputs/observer"))?;
    plan::private_job(Path::new("/output"), true)?;
    collect(plan, &target, pin)
}

fn collect(plan: &Plan, target: &Target, pin: &str) -> Result<()> {
    let udp = UdpSocket::bind("127.0.0.1:0")?;
    udp.set_nonblocking(true)?;
    let tcp = TcpListener::bind("127.0.0.1:0")?;
    tcp.set_nonblocking(true)?;
    let address = if target.actor.is_tcp() {
        tcp.local_addr()?
    } else {
        udp.local_addr()?
    };
    let expected = std::fs::metadata("/inputs/client")?;
    let mut raw_file = log(if target.actor.is_tcp() {
        "tcp.bin"
    } else {
        "quic.bin"
    })?;
    let mut clock_file = log("monotonic.jsonl")?;
    let mut child = Owned(
        Command::new("/inputs/client")
            .args([
                "--ignored",
                "--exact",
                target.actor.test(),
                "--nocapture",
                "--test-threads=1",
            ])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C")
            .env("HOME", "/tmp")
            .env("TMPDIR", "/tmp")
            .env("AEGIS_QUIC_FIRST_FLIGHT_PEER", address.to_string())
            .env("AEGIS_QUIC_FIRST_FLIGHT_CARRIER", target.actor.carrier())
            .env("AEGIS_WIRE_TCP_PEER", address.to_string())
            .env("AEGIS_WIRE_TCP_SNI", &target.sni)
            .stdin(Stdio::null())
            .stdout(log("actor.stdout")?)
            .stderr(log("actor.stderr")?)
            .spawn()?,
    );
    let start_ticks = process_image(child.0.id(), &expected)?;
    need(
        std::fs::read_to_string(format!("/proc/{}/attr/current", child.0.id()))?.trim()
            == plan.apparmor_label,
        "actor_apparmor",
    )?;
    let outcome = receive(
        &mut child.0,
        &udp,
        &tcp,
        target.actor.is_tcp(),
        &mut raw_file,
        &mut clock_file,
    );
    raw_file.sync_all()?;
    clock_file.sync_all()?;
    save(
        plan,
        pin,
        child.0.id(),
        start_ticks,
        address,
        outcome?,
        target.actor.is_tcp(),
    )
}

fn save(
    plan: &Plan,
    pin: &str,
    pid: u32,
    start_ticks: u64,
    address: SocketAddr,
    received: Received,
    is_tcp: bool,
) -> Result<()> {
    let mut namespace_inodes = [0; 6];
    for (at, name) in ["user", "net", "mnt", "pid", "ipc", "uts"]
        .iter()
        .enumerate()
    {
        namespace_inodes[at] = std::fs::metadata(format!("/proc/self/ns/{name}"))?.ino();
    }
    let Received {
        raw,
        times_ms,
        ended_ms,
        peer,
        window_ms,
    } = received;
    if !is_tcp {
        write_json(
            Path::new("/output/timing.json"),
            &Ledger {
                raw_sha256: sha(&raw),
                times_ms,
                ended_ms,
            },
        )?;
    }
    write_json(
        Path::new("/output/capture.json"),
        &Capture {
            plan_sha256: pin.into(),
            source_commit: plan.source_commit.clone(),
            client_sha256: plan.client.sha256.clone(),
            observer_sha256: plan.observer.sha256.clone(),
            raw_sha256: sha(&raw),
            kernel_image_verified_at_exec_start: true,
            pid,
            start_ticks,
            receiver: address.to_string(),
            peer: peer.to_string(),
            window_ms,
            namespace_inodes,
        },
    )
}

fn read_tcp(
    listener: &TcpListener,
    connection: &mut Option<TcpStream>,
    peer: &mut Option<SocketAddr>,
    first: &mut Option<Instant>,
    raw: &mut Vec<u8>,
    file: &mut File,
    buffer: &mut [u8],
) -> Result<()> {
    match listener.accept() {
        Ok((stream, source)) => {
            need(connection.is_none(), "multiple_tcp_connections")?;
            stream.set_nonblocking(true)?;
            *connection = Some(stream);
            *peer = Some(source);
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
        Err(e) => return Err(e),
    }
    if let Some(stream) = connection.as_mut() {
        match stream.read(buffer) {
            Ok(0) => {}
            Ok(n) => {
                need(raw.len() + n <= 65536, "tcp_byte_budget")?;
                first.get_or_insert_with(Instant::now);
                file.write_all(&buffer[..n])?;
                raw.extend_from_slice(&buffer[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn actor_end(child: &mut Child, first: Option<Instant>, ended: &mut Option<u64>) -> Result<()> {
    if ended.is_none() {
        if let Some(status) = child.try_wait()? {
            need(status.success(), "actor_exit_refused")?;
            *ended = Some(
                first
                    .ok_or_else(|| io::Error::other("actor_no_bytes"))?
                    .elapsed()
                    .as_millis() as u64,
            );
        }
    }
    Ok(())
}

fn receive(
    child: &mut Child,
    udp: &UdpSocket,
    tcp: &TcpListener,
    is_tcp: bool,
    raw_file: &mut File,
    clock_file: &mut File,
) -> Result<Received> {
    let start = Instant::now();
    let mut first = None;
    let mut ended = None;
    let mut connection: Option<TcpStream> = None;
    let mut peer = None;
    let mut raw = Vec::new();
    let mut times = Vec::new();
    let mut buffer = [0; 65536];
    while start.elapsed() < Duration::from_secs(6) {
        if is_tcp {
            read_tcp(
                tcp,
                &mut connection,
                &mut peer,
                &mut first,
                &mut raw,
                raw_file,
                &mut buffer,
            )?;
        } else {
            loop {
                match udp.recv_from(&mut buffer) {
                    Ok((n, source)) => {
                        need(
                            raw.len() + 2 + n <= 256 * 1024 && times.len() < 32,
                            "udp_budget",
                        )?;
                        need(
                            n <= 65507 && n > 0 && peer.is_none_or(|old| old == source),
                            "mixed_udp_tuple",
                        )?;
                        peer = Some(source);
                        let begin = first.get_or_insert_with(Instant::now);
                        times.push(begin.elapsed().as_millis() as u64);
                        raw_file.write_all(&(n as u16).to_be_bytes())?;
                        raw_file.write_all(&buffer[..n])?;
                        writeln!(
                            clock_file,
                            "{}",
                            serde_json::json!({"elapsed_ns":begin.elapsed().as_nanos(),"size":n,"peer":source.to_string()})
                        )?;
                        raw.extend_from_slice(&(n as u16).to_be_bytes());
                        raw.extend_from_slice(&buffer[..n]);
                        need(times.len() <= 32, "udp_packet_count")?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
        }
        actor_end(child, first, &mut ended)?;
        if ended.is_some() && first.is_some_and(|t| t.elapsed() >= Duration::from_millis(4300)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    need(!raw.is_empty() && ended.is_some(), "capture_incomplete")?;
    let window_ms = first
        .ok_or_else(|| io::Error::other("no_first_byte"))?
        .elapsed()
        .as_millis() as u64;
    need((4300..=6100).contains(&window_ms), "capture_window")?;
    Ok(Received {
        raw,
        times_ms: times,
        ended_ms: ended.ok_or_else(|| io::Error::other("actor_deadline"))?,
        peer: peer.ok_or_else(|| io::Error::other("peer_missing"))?,
        window_ms,
    })
}
