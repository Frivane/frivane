//! Регрессия доступности флота с production TUN в изолированных netns.
//! TUN запускается через production-вход `maybe_spawn_ipv6_tun_engine`,
//! серверы перебираются общим `walk` с допуском маршрута Linux-флота.
use super::super::*;
use crate::ingress::wide::tun_smoltcp_engine::fleet_routes;
use aegis_core::own_fleet::{Manifest, Server, SignedManifest, SCHEMA};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const A: &str = "[2001:db8:60::a]:443";
const B: &str = "[2001:db8:60::b]:443";
const C: &str = "[2001:db8:60::c]:443";
const D: &str = "192.0.2.20:443";

fn label(server: &str) -> &'static str {
    match server {
        A => "A",
        B => "B",
        C => "C",
        D => "D",
        _ => "?",
    }
}

fn clock() -> u64 {
    now().unwrap()
}

fn signal(dir: &Path, name: &str) {
    fs::write(dir.join(name), b"1").unwrap();
}

async fn wait(dir: &Path, name: &str) {
    let until = Instant::now() + Duration::from_secs(90);
    while !dir.join(name).exists() {
        assert!(Instant::now() < until, "Истёк срок фазы {name}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn member(id: &str, relay: &str, ca: &str) -> Server {
    let relay: std::net::SocketAddr = relay.parse().unwrap();
    let mut enrollment = relay;
    enrollment.set_port(9445);
    Server {
        id: id.into(),
        relay,
        enrollment,
        outer_server_name: "relay.example.invalid".into(),
        inner_server_name: "inner.example.invalid".into(),
        enrollment_server_name: "enroll.example.invalid".into(),
        outer_ca_sha256: ca.into(),
        inner_ca_sha256: ca.into(),
        device_ca_sha256: ca.into(),
        role: Default::default(),
        exit_country: None,
    }
}

fn signed(dir: &Path, revision: u64, list: &[(&str, &str)]) -> Vec<u8> {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let binding: aegis_client::own_fleet::Binding =
        serde_json::from_slice(&fs::read(dir.join("binding.json")).unwrap()).unwrap();
    let manifest = Manifest {
        schema: SCHEMA.into(),
        fleet_id: binding.fleet_id.clone(),
        revision,
        issued_at_unix_secs: clock(),
        expires_at_unix_secs: clock() + 1800,
        home_exits: vec![],
        servers: list
            .iter()
            .map(|(id, relay)| member(id, relay, &binding.device_ca_sha256))
            .collect(),
    };
    let signer = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            fs::read(dir.join("signer.der")).unwrap(),
        )))
        .unwrap()
        .choose_scheme(&[rustls::SignatureScheme::ED25519])
        .unwrap();
    let signature = hex::encode(signer.sign(&manifest.signing_bytes().unwrap()).unwrap());
    serde_json::to_vec(&SignedManifest {
        manifest,
        signature,
    })
    .unwrap()
}

fn initialize(dir: &Path, list: &[(&str, &str)]) -> RelaySettings {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().unwrap();
    let ca = params.self_signed(&key).unwrap().pem();
    let signer = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let binding = aegis_client::own_fleet::Binding {
        version: 1,
        profile_sha256: "ab".repeat(32),
        fleet_id: "cd".repeat(32),
        signing_key: hex::encode(signer.public_key_raw()),
        mldsa65_key: None,
        device_ca_sha256: aegis_client::own_fleet::ca_digest(ca.as_bytes()).unwrap(),
    };
    for (name, value) in [
        (".lock", vec![]),
        ("bundle-profile.sha256", "ab".repeat(32).into_bytes()),
        ("device-ca.pem", ca.into_bytes()),
        ("binding.json", serde_json::to_vec(&binding).unwrap()),
        ("signer.der", signer.serialize_der()),
    ] {
        aegis_core::secret_file::write_private_new(&dir.join(name), &value).unwrap();
    }
    aegis_client::own_fleet::install(dir, binding, &signed(dir, 1, list), clock()).unwrap();
    let settings = RelaySettings {
        server: list[0].1.into(),
        server_name: "relay.example.invalid".into(),
        ca_cert: Some(dir.join("device-ca.pem")),
        inner_tls: Some(aegis_core::secure_channel::ClientSettings {
            server_name: "inner.example.invalid".into(),
            server_ca: dir.join("device-ca.pem"),
            cert: dir.join("device.pem"),
            key: dir.join("device.key"),
            kx_floor: None,
        }),
        transport_priority: vec![TunnelTransportFamily::GrpcStream],
        udp_transport_priority: Some(vec![]),
        ..Default::default()
    };
    aegis_core::secret_file::write_private_new(
        &dir.join("settings.json"),
        &serde_json::to_vec(&settings).unwrap(),
    )
    .unwrap();
    settings
}

/// Минимальная операция поверх настоящего `connect_relay_tcp`.
struct Wire {
    calls: Vec<String>,
}

impl Operation for Wire {
    type Output = ();
    async fn run(&mut self, settings: &RelaySettings) -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        self.calls.push(settings.server.clone());
        let dialed = match tokio::time::timeout(
            Duration::from_secs(3),
            crate::relay::connect_relay_tcp(&settings.server),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(std::io::Error::from(std::io::ErrorKind::TimedOut)),
        };
        let mut stream = dialed.map_err(aegis_client::carrier_session::DialFailure::new)?;
        let mut bytes = [0; 4];
        stream.write_all(b"ping").await?;
        stream.read_exact(&mut bytes).await?;
        anyhow::ensure!(&bytes == b"pong", "Ответ фикстуры отклонён");
        authenticated(settings).await?;
        Ok(())
    }
}

struct Outcome {
    ok: bool,
    calls: Vec<&'static str>,
    error: String,
}

async fn cycle(name: &str, settings: &RelaySettings) -> Outcome {
    let mut wire = Wire { calls: vec![] };
    let result = walk(settings, &mut wire).await;
    let outcome = Outcome {
        ok: result.is_ok(),
        calls: wire.calls.iter().map(|server| label(server)).collect(),
        error: result.err().map(|e| format!("{e:#}")).unwrap_or_default(),
    };
    println!(
        "REVIEW: цикл «{name}»: успех={}, попытки={:?}, ошибка=«{}»",
        outcome.ok, outcome.calls, outcome.error
    );
    outcome
}

struct Live {
    workers: crate::wide_workers::WideWorkers,
    gate: crate::ingress::wide::forward_gate::ForwardGateOwner,
    owner: crate::ingress::wide::tun_smoltcp_engine::Ipv6ExcludeOwner,
}

/// Production-вход захвата IPv6: тот же вызов, что в `run_client_inner`.
async fn start(relay: &RelaySettings, ledger: &Path) -> Result<Live, String> {
    let mut cfg = crate::Settings::default();
    cfg.ingress.wide.ipv6_tun_carried = true;
    cfg.relay = relay.clone();
    let gate = crate::ingress::wide::forward_gate::ForwardGateOwner::closed();
    let owner = fleet_routes::test_owner(ledger);
    let mut workers = crate::wide_workers::WideWorkers::new();
    match crate::maybe_spawn_ipv6_tun_engine(&cfg, &mut workers, gate.gate(), &owner).await {
        Ok(()) => Ok(Live {
            workers,
            gate,
            owner,
        }),
        Err(error) => Err(format!("{error:#}")),
    }
}

async fn stop(mut live: Live) {
    assert!(
        live.workers.pending_failure().is_none(),
        "Рабочий захвата завершился ошибкой"
    );
    let Live {
        workers,
        gate,
        owner,
    } = live;
    drop(workers);
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(owner);
    drop(gate);
    let until = Instant::now() + Duration::from_secs(10);
    while Path::new("/sys/class/net/aegis-tun0").exists() {
        assert!(Instant::now() < until, "TUN не удалён после остановки");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn tun_stats(name: &str) -> u64 {
    let read = |file: &str| -> u64 {
        fs::read_to_string(format!("/sys/class/net/aegis-tun0/statistics/{file}"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    };
    let (tx, rx) = (read("tx_packets"), read("rx_packets"));
    println!("REVIEW: живой production TUN, {name}: ядро→TUN {tx}, TUN→ядро {rx}");
    tx
}

fn reimport(dir: &Path, list: &[(&str, &str)]) {
    let state = aegis_client::own_fleet::read(dir).unwrap().unwrap();
    let trust = aegis_core::own_fleet::Trust {
        fleet_id: state.binding.fleet_id,
        signing_key: hex::decode(state.binding.signing_key)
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
        device_ca_sha256: state.binding.device_ca_sha256,
    };
    let envelope =
        aegis_core::own_fleet::envelope::issue(&signed(dir, 2, list), &trust, clock()).unwrap();
    aegis_client::own_fleet::import_envelope(dir, envelope.as_bytes(), clock()).unwrap();
}

async fn stage_dual_first(dir: PathBuf) {
    let s = initialize(&dir, &[("a", A), ("b", B)]);
    let live = start(&s, &dir.join("ledger-1"))
        .await
        .expect("TUN должен стартовать");
    signal(&dir, "ready-dual-first");
    wait(&dir, "go-dual-first").await;
    let r = cycle("смена сервера", &s).await;
    assert!(r.ok && r.calls == ["A", "B"]);
    assert!(tun_stats("после смены сервера") > 0);
    signal(&dir, "rotated");
    wait(&dir, "all-down").await;
    let r = cycle("отказ всех серверов", &s).await;
    assert!(!r.ok && r.calls == ["B", "A"]);
    signal(&dir, "exhausted");
    wait(&dir, "import").await;
    reimport(&dir, &[("a", A), ("c", C)]);
    let r = cycle("после импорта резервного конверта", &s).await;
    assert!(r.ok && r.calls == ["A", "C"]);
    assert_eq!(
        aegis_client::own_fleet::read(&dir)
            .unwrap()
            .unwrap()
            .checkpoint
            .revision,
        2
    );
    tun_stats("после импорта");
    signal(&dir, "imported");
    wait(&dir, "stop-dual-first").await;
    stop(live).await;
}

async fn stage_dual_restart(dir: PathBuf) {
    let s: RelaySettings =
        serde_json::from_slice(&fs::read(dir.join("settings.json")).unwrap()).unwrap();
    let live = start(&s, &dir.join("ledger-2"))
        .await
        .expect("TUN должен стартовать");
    signal(&dir, "ready-dual-restart");
    wait(&dir, "go-dual-restart").await;
    let r = cycle("после перезапуска клиента", &s).await;
    assert!(r.ok && r.calls == ["C"]);
    tun_stats("после перезапуска");
    signal(&dir, "restarted");
    wait(&dir, "stop-dual-restart").await;
    stop(live).await;
}

async fn stage_grant(dir: PathBuf) {
    // The F20 owner must also skip an unavailable IPv4 family before selecting
    // its one immutable IPv6 pin. Every edit stays in this worker's netns.
    let family_dir = dir.join("family");
    fs::create_dir(&family_dir).unwrap();
    let family = initialize(&family_dir, &[("d", D), ("b", B)]);
    assert_eq!(fleet_routes::grant_excludes(&family).unwrap(), Some(vec![]));
    let ip = |args: &[&str]| {
        assert!(std::process::Command::new("ip")
            .args(args)
            .status()
            .unwrap()
            .success());
    };
    ip(&["-4", "route", "del", "default"]);
    ip(&["-4", "addr", "del", "192.0.2.10/24", "dev", "wan0"]);
    assert_eq!(
        fleet_routes::grant_excludes(&family).unwrap(),
        Some(vec!["2001:db8:60::b".parse().unwrap()])
    );
    ip(&["-4", "addr", "add", "192.0.2.10/24", "dev", "wan0"]);
    ip(&["-4", "route", "add", "default", "via", "192.0.2.1"]);

    let mut s = initialize(&dir, &[("b", B), ("d", D)]);
    s.server = D.into();
    let expected = vec!["2001:db8:60::b".parse::<std::net::Ipv6Addr>().unwrap()];
    assert_eq!(
        fleet_routes::grant_excludes(&s).unwrap(),
        Some(expected.clone())
    );
    let owner = fleet_routes::test_owner(&dir.join("grant-ledger"));
    let mut cfg = crate::ingress::wide::tun_smoltcp_engine::TunEngineConfig::new(s.clone());
    cfg.exclude_ledger = Some(owner.ledger());
    // Exercise the immutable route admission without starting an owner.
    cfg.capture_grant_socket = Some("/unused-test-grant".into());
    fleet_routes::configure(&mut cfg).unwrap();
    assert_eq!(
        cfg.relay_excludes,
        expected
            .into_iter()
            .map(std::net::IpAddr::V6)
            .collect::<Vec<_>>()
    );
    let r = cycle("F20: выбранный IPv6-вход", &s).await;
    assert!(r.ok && r.calls == ["B"]);
    reimport(&dir, &[("c", C), ("d", D)]);
    let r = cycle("F20: новый вход вне grant", &s).await;
    assert!(
        r.ok && r.calls == ["D"],
        "Отказ grant должен продолжать перебор"
    );
}

async fn stage_v6_loss(dir: PathBuf) {
    let mut s = initialize(&dir, &[("b", B), ("d", D)]);
    s.server = D.into(); // Старые настройки не определяют IPv6 grant флота.
    assert_eq!(
        fleet_routes::grant_excludes(&s).unwrap(),
        Some(vec!["2001:db8:60::b".parse().unwrap()])
    );
    let mut live = start(&s, &dir.join("ledger-3"))
        .await
        .expect("TUN должен стартовать");
    signal(&dir, "ready-v6-loss");
    wait(&dir, "go-v6-loss").await;
    let r = cycle("смешанный флот, IPv6 default есть", &s).await;
    assert!(r.ok && r.calls == ["B"]);
    signal(&dir, "checked");
    wait(&dir, "v6-gone").await;
    let r = cycle("смешанный флот, IPv6 default пропал", &s).await;
    assert!(
        r.ok && r.calls == ["B"],
        "Готовый пин должен пережить пропажу default"
    );
    println!(
        "REVIEW: после пропажи IPv6 default рабочий захвата жив: {}",
        live.workers.pending_failure().is_none()
    );
    fs::write(
        dir.join("v6-loss.json"),
        format!(
            "{{\"ok\":{},\"calls\":{:?},\"d_tried\":{}}}",
            r.ok,
            r.calls,
            r.calls.contains(&"D")
        ),
    )
    .unwrap();
    signal(&dir, "measured");
    wait(&dir, "pin-gone").await;
    let r = cycle("пин и default отсутствуют", &s).await;
    assert!(
        r.ok && r.calls == ["D"],
        "Ошибка маршрута должна пропускать IPv6-сервер"
    );
    signal(&dir, "fallback-checked");
    wait(&dir, "v6-back").await;
    let r = cycle("смешанный флот, IPv6 default возвращён", &s).await;
    assert!(r.ok);
    // Флот только из IPv6: обход через D не может скрыть потерю пина.
    reimport(&dir, &[("b", B)]);
    let r = cycle("только IPv6, пин B установлен", &s).await;
    assert!(r.ok && r.calls == ["B"]);
    signal(&dir, "restored");
    wait(&dir, "pin-dropped").await;
    let r = cycle("Д3: пин B удалён из ядра", &s).await;
    assert!(
        r.ok && r.calls == ["B"],
        "Пин должен восстановиться без перезапуска"
    );
    assert!(live.workers.pending_failure().is_none());
    signal(&dir, "pin-restored");
    wait(&dir, "gateway-changed").await;
    let r = cycle("О1: шлюз пина исчез, default на новом шлюзе", &s).await;
    assert!(
        r.ok && r.calls == ["B"],
        "Устаревший пин должен сменить шлюз в следующем цикле без перезапуска"
    );
    assert!(live.workers.pending_failure().is_none());
    signal(&dir, "gateway-repaired");
    multipath_cycles(&dir, &s).await;
    assert!(live.workers.pending_failure().is_none());
    wait(&dir, "stop-v6-loss").await;
    stop(live).await;
}

async fn multipath_cycles(dir: &Path, settings: &RelaySettings) {
    for (event, name) in [
        ("multipath-kept", "О4: пин через второй годный nexthop"),
        ("multipath-lost", "О4: пина нет, первый годный nexthop"),
        ("multipath-linkdown", "О4: первый nexthop с linkdown"),
        ("multipath-restored", "О4: обычный default возвращён"),
    ] {
        wait(dir, event).await;
        let r = cycle(name, settings).await;
        assert!(r.ok && r.calls == ["B"], "{name}");
        signal(dir, &format!("{event}-checked"));
    }
}

async fn stage_v4_control(dir: PathBuf) {
    let plain = RelaySettings {
        server: D.into(),
        server_name: "relay.example.invalid".into(),
        ..Default::default()
    };
    let live = start(&plain, &dir.join("ledger-4")).await;
    println!(
        "REVIEW: контроль без флота, IPv4-only uplink: TUN стартовал={}",
        live.is_ok()
    );
    stop(live.expect("прежний путь без флота должен стартовать")).await;
    let fleet_dir = dir.join("fleet");
    fs::create_dir(&fleet_dir).unwrap();
    let s = initialize(&fleet_dir, &[("d", D)]);
    let r = cycle("флот только IPv4 без TUN", &s).await;
    assert!(r.ok && r.calls == ["D"]);
    let live = start(&s, &dir.join("ledger-5")).await;
    println!(
        "REVIEW: контроль флота только из IPv4, IPv4-only uplink: TUN стартовал={}",
        live.is_ok()
    );
    let live = live.expect("флот только из IPv4 должен стартовать");
    let r = cycle("флот только IPv4 под TUN", &s).await;
    assert!(r.ok);
    stop(live).await;
}

async fn stage_v4_mixed(dir: PathBuf) {
    let s = initialize(&dir, &[("b", B), ("d", D)]);
    assert_eq!(fleet_routes::grant_excludes(&s).unwrap(), Some(vec![]));
    let r = cycle("смешанный флот без TUN, IPv4-only uplink", &s).await;
    assert!(r.ok && r.calls == ["B", "D"]);
    let live = start(&s, &dir.join("ledger-6")).await;
    println!(
        "REVIEW: смешанный флот, IPv4-only uplink: TUN стартовал={}; ошибка=«{}»",
        live.is_ok(),
        live.as_ref().err().cloned().unwrap_or_default()
    );
    println!(
        "REVIEW: TUN существует после старта: {}",
        Path::new("/sys/class/net/aegis-tun0").exists()
    );
    fs::write(
        dir.join("v4-mixed.json"),
        format!("{{\"started\":{}}}", live.is_ok()),
    )
    .unwrap();
    let live = live.expect("Смешанный флот должен стартовать на IPv4 uplink");
    let r = cycle("смешанный флот под TUN, IPv4-only uplink", &s).await;
    assert!(r.ok && r.calls == ["D"]);
    println!("REVIEW: цикл под TUN успешен={}", r.ok);
    stop(live).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "Частная проба ревью только внутри изолированной netns"]
async fn stage() {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .with_max_level(tracing::Level::INFO)
        .try_init();
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert_ne!(
        fs::read_link("/proc/self/ns/net")
            .unwrap()
            .to_string_lossy(),
        std::env::var("REVIEW_HOST_NET").unwrap()
    );
    assert_eq!(
        unsafe {
            libc::mount(
                c"none".as_ptr(),
                c"/sys/fs/cgroup".as_ptr(),
                c"cgroup2".as_ptr(),
                0,
                std::ptr::null(),
            )
        },
        0
    );
    let group = PathBuf::from(std::env::var("REVIEW_GROUP").unwrap());
    fs::write(group.join("cgroup.procs"), std::process::id().to_string()).unwrap();
    let dir = PathBuf::from(std::env::var("REVIEW_STATE").unwrap());
    let stage = std::env::var("REVIEW_STAGE").unwrap();
    match stage.as_str() {
        "dual-first" => stage_dual_first(dir).await,
        "dual-restart" => stage_dual_restart(dir).await,
        "grant" => stage_grant(dir).await,
        "v6-loss" => stage_v6_loss(dir).await,
        "v4-control" => stage_v4_control(dir).await,
        "v4-mixed" => stage_v4_mixed(dir).await,
        other => panic!("Неизвестная фаза {other}"),
    }
}
