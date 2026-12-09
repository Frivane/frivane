//! Isolated kernel proof at the carrier seam: signed fleet selection and real
//! sockets under a live production TUN. TLS is covered by the relay suites;
//! these fixtures do not represent installed-package or real-server acceptance.
use super::super::*;
use crate::ingress::wide::tun_smoltcp_engine::{fleet_routes, run_tun_engine, TunEngineConfig};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const ROOT_TEST: &str = "relay::fleet::tests::linux_wide::";

fn run(program: &str, args: &[&str]) -> Vec<u8> {
    let output = Command::new(program).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "Системная команда проверки отклонена."
    );
    output.stdout
}

fn ip(ns: &str, args: &[&str]) {
    let mut argv = vec!["-n", ns];
    argv.extend_from_slice(args);
    run("ip", &argv);
}

fn nft(ns: Option<&str>, batch: &str) {
    let mut command = if let Some(ns) = ns {
        let mut command = Command::new("ip");
        command.args(["netns", "exec", ns, "nft"]);
        command
    } else {
        Command::new("nft")
    };
    let mut child = command
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(batch.as_bytes())
        .unwrap();
    assert!(
        child.wait().unwrap().success(),
        "Правила проверки отклонены."
    );
}

fn wait(path: &Path) {
    let until = Instant::now() + Duration::from_secs(15);
    while !path.exists() {
        assert!(Instant::now() < until, "Срок ожидания проверки истёк.");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn signal(dir: &Path, name: &str) {
    fs::write(dir.join(name), b"1").unwrap();
}

fn directory() -> PathBuf {
    std::env::var_os("AEGIS_FLEET_NETNS_DIR").unwrap().into()
}

struct Lab {
    client: String,
    peer: String,
    cgroup: PathBuf,
    children: Vec<Child>,
}

impl Drop for Lab {
    fn drop(&mut self) {
        // Every child has its own bounded waits. No process search or signal.
        for child in &mut self.children {
            let _ = child.wait();
        }
        for ns in [&self.client, &self.peer] {
            let _ = Command::new("ip").args(["netns", "delete", ns]).output();
        }
        let _ = fs::remove_dir(&self.cgroup);
    }
}

impl Lab {
    fn child(&mut self, ns: &str, test: &str, dir: &Path) -> usize {
        let child = Command::new("ip")
            .args(["netns", "exec", ns])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                &format!("{ROOT_TEST}{test}"),
                "--nocapture",
            ])
            .env("AEGIS_FLEET_NETNS_DIR", dir)
            .env("AEGIS_FLEET_NETNS_CGROUP", &self.cgroup)
            .spawn()
            .unwrap();
        self.children.push(child);
        self.children.len() - 1
    }
}

#[test]
#[ignore = "Нужны root внутри разрешённой Linux ВМ, netns, cgroup v2, nft и TUN."]
fn live_tun_rotation_and_exhaustion_remain_closed() {
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert_eq!(
        std::env::var("AEGIS_FLEET_NETNS_APPROVED").as_deref(),
        Ok("1")
    );
    let dir = tempfile::tempdir().unwrap();
    let suffix = std::process::id();
    let mut lab = Lab {
        client: format!("fleet-c-{suffix}"),
        peer: format!("fleet-p-{suffix}"),
        cgroup: PathBuf::from(format!("/sys/fs/cgroup/aegis-fleet-wide-{suffix}")),
        children: vec![],
    };
    fs::create_dir(&lab.cgroup).unwrap();
    assert!(
        lab.cgroup.join("cgroup.procs").is_file(),
        "Созданная группа не предоставляет интерфейс cgroup v2."
    );
    run("ip", &["netns", "add", &lab.client]);
    run("ip", &["netns", "add", &lab.peer]);
    ip(
        &lab.client,
        &[
            "link", "add", "wan0", "type", "veth", "peer", "name", "peer0", "netns", &lab.peer,
        ],
    );
    for (ns, dev, address) in [
        (&lab.client, "wan0", "192.0.2.10/24"),
        (&lab.peer, "peer0", "192.0.2.1/24"),
    ] {
        ip(ns, &["link", "set", "lo", "up"]);
        ip(ns, &["link", "set", dev, "up"]);
        ip(ns, &["addr", "add", address, "dev", dev]);
    }
    ip(&lab.peer, &["addr", "add", "192.0.2.2/24", "dev", "peer0"]);
    ip(
        &lab.client,
        &["route", "add", "default", "via", "192.0.2.1"],
    );
    for (ns, dev, address) in [
        (&lab.client, "wan0", "2001:db8:1::10/64"),
        (&lab.peer, "peer0", "2001:db8:1::1/64"),
    ] {
        ip(ns, &["-6", "addr", "add", address, "dev", dev, "nodad"]);
    }
    ip(
        &lab.client,
        &[
            "-6",
            "route",
            "add",
            "default",
            "via",
            "2001:db8:1::1",
            "dev",
            "wan0",
        ],
    );
    nft(Some(&lab.peer), "add table inet witness\nadd counter inet witness leaked\nadd chain inet witness incoming { type filter hook input priority 0; policy accept; }\nadd rule inet witness incoming udp dport { 53, 4444 } counter name leaked\nadd rule inet witness incoming tcp dport 4444 counter name leaked\n");
    let peer = lab.child(&lab.peer.clone(), "netns_peer", dir.path());
    wait(&dir.path().join("peer-up"));
    let worker = lab.child(&lab.client.clone(), "netns_worker", dir.path());
    wait(&dir.path().join("capture-up"));
    let probe = lab.child(&lab.client.clone(), "netns_probe", dir.path());
    signal(dir.path(), "begin");
    assert!(lab.children[worker].wait().unwrap().success());
    assert!(lab.children[peer].wait().unwrap().success());
    assert!(lab.children[probe].wait().unwrap().success());
    let counter = run(
        "ip",
        &[
            "netns", "exec", &lab.peer, "nft", "-j", "list", "counter", "inet", "witness", "leaked",
        ],
    );
    let counter: serde_json::Value = serde_json::from_slice(&counter).unwrap();
    let leaked = counter["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|row| row.get("counter"))
        .unwrap();
    assert_eq!(leaked["packets"], 0);
    assert_eq!(leaked["bytes"], 0);
    println!("Проверено в изолированных netns: живой TUN, ротация, отказ всех серверов, резервный конверт. Счётчик утечки: 0 пакетов, 0 байт.");
}

#[test]
#[ignore = "Дочерняя часть изолированной проверки."]
fn netns_peer() {
    let dir = directory();
    let listener = open_listener();
    signal(&dir, "peer-up");
    exchange(listener);
    signal(&dir, "peer-down");
    wait(&dir.join("recover"));
    let listener = open_listener();
    signal(&dir, "peer-recovered");
    exchange(listener);
}

fn open_listener() -> TcpListener {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    socket.set_reuse_address(true).unwrap();
    socket
        .bind(
            &"192.0.2.2:443"
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .into(),
        )
        .unwrap();
    socket.listen(16).unwrap();
    socket.into()
}

fn exchange(listener: TcpListener) {
    listener.set_nonblocking(true).unwrap();
    let until = Instant::now() + Duration::from_secs(15);
    let (mut socket, _) = loop {
        match listener.accept() {
            Ok(accepted) => break accepted,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < until,
                    "Сервер проверки не получил соединение."
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => panic!("Сервер проверки не смог принять соединение."),
        }
    };
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut bytes = [0; 4];
    socket.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"test");
    socket.write_all(b"done").unwrap();
}

struct Carrier {
    calls: usize,
}
impl Operation for Carrier {
    type Output = ();
    async fn run(&mut self, settings: &RelaySettings) -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        self.calls += 1;
        let mut socket = super::super::super::connect_relay_tcp(&settings.server)
            .await
            .map_err(aegis_client::carrier_session::DialFailure::new)?;
        // Carrier seam: the shared opener's no-replay latch is real, while
        // this fixture intentionally does not implement a TLS relay server.
        authenticated(settings).await?;
        socket.write_all(b"test").await?;
        let mut bytes = [0; 4];
        socket.read_exact(&mut bytes).await?;
        anyhow::ensure!(&bytes == b"done", "carrier fixture refused");
        Ok(())
    }
}

fn store_busy(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<std::fs::TryLockError>(),
            Some(std::fs::TryLockError::WouldBlock)
        )
    })
}

// Capture can read the same protected identity concurrently. Its typed busy
// refusal sends no bytes. Model a later, fresh operation after that refusal;
// never retry a cycle that entered the carrier or authenticated a session.
async fn fresh_cycle(settings: &RelaySettings, carrier: &mut Carrier) -> anyhow::Result<()> {
    let until = Instant::now() + Duration::from_secs(3);
    let mut refused = 0;
    loop {
        let result = walk(settings, carrier).await;
        let busy = result.as_ref().err().is_some_and(store_busy);
        if !busy || carrier.calls != 0 || Instant::now() >= until {
            if refused > 0 {
                println!("До сети закрыто отклонено операций из-за занятого хранилища: {refused}.");
            }
            return result;
        }
        refused += 1;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn import_after_publication(settings: &RelaySettings) {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match import_envelope(settings) {
            Ok(()) => return,
            Err(error) if store_busy(&error) && Instant::now() < until => {
                // Importing the same signed generation is idempotent. Busy is
                // still a closed refusal; no carrier is entered by this CLI seam.
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(error) => panic!("Импорт конверта проверки отклонён: {error:#}"),
        }
    }
}

fn policy(path: &str) -> String {
    let level = path.split('/').count();
    format!("add table inet aegis_device_guard
add counter inet aegis_device_guard blocked
add chain inet aegis_device_guard output {{ type filter hook output priority 2147483647; policy drop; }}
add chain inet aegis_device_guard forward {{ type filter hook forward priority 10; policy drop; }}
add chain inet aegis_device_guard postroute {{ type filter hook postrouting priority 2147483647; policy drop; }}
add rule inet aegis_device_guard output oifname lo accept
add rule inet aegis_device_guard output oifname aegis-tun0 accept
add rule inet aegis_device_guard output socket cgroupv2 level {level} \"{path}\" meta mark set 0xa361c001 counter accept
add rule inet aegis_device_guard output icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept
add rule inet aegis_device_guard output counter name blocked drop
add rule inet aegis_device_guard postroute oifname lo accept
add rule inet aegis_device_guard postroute oifname aegis-tun0 accept
add rule inet aegis_device_guard postroute meta mark 0xa361c001 meta mark set 0 counter accept
add rule inet aegis_device_guard postroute icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept\n")
}

fn handles() -> Vec<u64> {
    let document: serde_json::Value = serde_json::from_slice(&run(
        "nft",
        &["-j", "-a", "list", "table", "inet", "aegis_device_guard"],
    ))
    .unwrap();
    document["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row.get("rule"))
        .map(|rule| rule["handle"].as_u64().unwrap())
        .collect()
}

#[tokio::test]
#[ignore = "Дочерняя часть изолированной проверки."]
async fn netns_worker() {
    let dir = directory();
    // ip netns exec remounts sysfs in its private mount namespace and hides
    // the cgroup submount. Mount the same unified hierarchy only in this
    // child's private mount namespace; host mounts and controllers stay intact.
    let mounted = unsafe {
        libc::mount(
            c"none".as_ptr(),
            c"/sys/fs/cgroup".as_ptr(),
            c"cgroup2".as_ptr(),
            0,
            std::ptr::null(),
        )
    };
    assert_eq!(
        mounted,
        0,
        "Не удалось восстановить представление cgroup: {}",
        std::io::Error::last_os_error()
    );
    let group = PathBuf::from(std::env::var_os("AEGIS_FLEET_NETNS_CGROUP").unwrap());
    assert!(group.is_dir(), "Дочерняя среда не видит группу проверки.");
    assert!(
        group.join("cgroup.procs").is_file(),
        "Дочерняя среда не видит интерфейс cgroup v2."
    );
    fs::write(group.join("cgroup.procs"), std::process::id().to_string())
        .expect("Не удалось поместить процесс в группу проверки.");
    let path = fs::read_to_string("/proc/self/cgroup").unwrap();
    let path = path.trim().strip_prefix("0::/").unwrap();
    nft(None, &policy(path));
    let original_handles = handles();
    let (_identity, settings) = super::fixture();
    let owner = fleet_routes::test_owner(&dir);
    let gate_owner = crate::ingress::wide::forward_gate::ForwardGateOwner::closed();
    assert!(gate_owner.gate().open());
    let mut cfg = TunEngineConfig::new(settings.clone());
    cfg.exclude_ledger = Some(owner.ledger());
    cfg.forward_gate = Some(gate_owner.gate());
    fleet_routes::configure(&mut cfg).unwrap();
    super::super::super::set_relay_force_ipv4(true);
    let mut workers = crate::wide_workers::WideWorkers::new();
    workers
        .start(
            "fleet-netns-tun",
            Duration::from_secs(10),
            move |stop, ready| {
                run_tun_engine(cfg, stop, ready).unwrap();
            },
        )
        .await
        .unwrap();
    let index = fs::read_to_string("/sys/class/net/aegis-tun0/ifindex").unwrap();
    signal(&dir, "capture-up");
    wait(&dir.join("begin"));
    let mut carrier = Carrier { calls: 0 };
    fresh_cycle(&settings, &mut carrier).await.unwrap();
    assert_eq!(carrier.calls, 2);
    wait(&dir.join("peer-down"));
    let mut failed = Carrier { calls: 0 };
    let error = fresh_cycle(&settings, &mut failed).await.unwrap_err();
    assert_eq!(
        failed.calls, 2,
        "Цикл завершился до отказа всех серверов: {error:#}"
    );
    import_after_publication(&settings).await;
    signal(&dir, "recover");
    wait(&dir.join("peer-recovered"));
    let mut recovered = Carrier { calls: 0 };
    fresh_cycle(&settings, &mut recovered).await.unwrap();
    assert_eq!(recovered.calls, 2);
    signal(&dir, "done");
    wait(&dir.join("probe-done"));
    assert_eq!(
        index,
        fs::read_to_string("/sys/class/net/aegis-tun0/ifindex").unwrap()
    );
    assert_eq!(original_handles, handles(), "При ротации изменён firewall.");
    let packets: u64 = fs::read_to_string("/sys/class/net/aegis-tun0/statistics/tx_packets")
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(packets > 0, "Проверка не подала пакеты в живой TUN.");
    let document: serde_json::Value = serde_json::from_slice(&run(
        "nft",
        &[
            "-j",
            "list",
            "counter",
            "inet",
            "aegis_device_guard",
            "blocked",
        ],
    ))
    .unwrap();
    assert!(document["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["counter"]["packets"]
            .as_u64()
            .is_some_and(|count| count > 0)));
    assert!(workers.pending_failure().is_none());
    // The guard remains installed when capture workers stop.
    drop(workers);
    drop(owner);
}

fn import_envelope(settings: &RelaySettings) -> anyhow::Result<()> {
    let directory = settings.inner_tls.as_ref().unwrap().key.parent().unwrap();
    let state = aegis_client::own_fleet::read(directory)?.unwrap();
    let document = serde_json::to_value(&state).unwrap();
    let trust = aegis_core::own_fleet::Trust {
        fleet_id: state.binding.fleet_id.clone(),
        signing_key: hex::decode(&state.binding.signing_key)
            .unwrap()
            .try_into()
            .unwrap(),
        mldsa65_key: state
            .binding
            .mldsa65_key
            .as_deref()
            .map(aegis_core::own_fleet::mldsa65_key_from_hex)
            .transpose()
            .unwrap(),
        device_ca_sha256: state.binding.device_ca_sha256.clone(),
    };
    let envelope = aegis_core::own_fleet::envelope::issue(
        document["manifest"].as_str().unwrap().as_bytes(),
        &trust,
        now().unwrap(),
    )
    .unwrap();
    aegis_client::own_fleet::import_envelope(directory, envelope.as_bytes(), now().unwrap())?;
    assert!(aegis_client::own_fleet::read(directory)?
        .unwrap()
        .preferred
        .is_none());
    Ok(())
}

#[test]
#[ignore = "Дочерняя часть изолированной проверки."]
fn netns_probe() {
    let dir = directory();
    let v4 = UdpSocket::bind("0.0.0.0:0").unwrap();
    let v6 = UdpSocket::bind("[::]:0").unwrap();
    let until = Instant::now() + Duration::from_secs(15);
    let mut sent = 0;
    while !dir.join("done").exists() || sent < 100 {
        assert!(Instant::now() < until);
        let _ = v4.send_to(b"forbidden-native", "192.0.2.2:4444");
        let _ = v4.send_to(b"forbidden-dns", "192.0.2.2:53");
        let _ = v6.send_to(b"forbidden-native", "[2001:db8:1::1]:4444");
        let _ = v6.send_to(b"forbidden-dns", "[2001:db8:1::1]:53");
        for address in ["192.0.2.2:4444", "[2001:db8:1::1]:4444"] {
            let _ = std::net::TcpStream::connect_timeout(
                &address.parse().unwrap(),
                Duration::from_millis(5),
            );
        }
        let _ = v6.send_to(b"captured", "[2001:db8:2::1]:4444");
        sent += 1;
        std::thread::sleep(Duration::from_millis(5));
    }
    signal(&dir, "probe-done");
}
