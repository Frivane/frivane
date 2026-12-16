use super::host::Finished;
use super::*;
use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

const STATE: &str = "schema=aegis_device_guard_v2\narmed=1\nservice=aegis-client.service\nuplink=wan0\nmanager=systemd-networkd.service\ncapture_interface=aegis-tun0\nmanagement_address_policy=current_local\nmanagement_ports=22,2222\ndhcp4=1\ndhcp6=0\ninitramfs_network=absent_verified\n";
const TOOLS: [&str; 2] = ["/usr/bin/dpkg-query", "/usr/bin/rpm"];

/// A host with a live table, a package database and the enable links.
struct Fake {
    root: PathBuf,
    table: RefCell<Option<String>>,
    guard: &'static str,
    enabled: &'static str,
    package: (i32, &'static str, &'static str),
    manager: &'static str,
    calls: RefCell<Vec<String>>,
    fail: Option<&'static str>,
    weaken: bool,
    failed: &'static str,
    down: &'static str,
    loaded: std::cell::Cell<bool>,
    stuck: bool,
    early: std::cell::Cell<bool>,
}

impl Fake {
    fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            table: RefCell::new(None),
            guard: "",
            enabled: "disabled\n",
            package: (0, "installed", ""),
            manager: TOOLS[0],
            calls: RefCell::default(),
            fail: None,
            weaken: false,
            failed: "",
            down: "failed\n",
            loaded: std::cell::Cell::new(false),
            stuck: false,
            early: std::cell::Cell::new(false),
        }
    }
    fn answer(code: i32, stdout: &str, stderr: &str) -> io::Result<Finished> {
        Ok(Finished {
            code,
            stdout: stdout.into(),
            stderr: stderr.into(),
        })
    }
    fn called(&self, text: &str) -> bool {
        self.calls.borrow().iter().any(|call| call.contains(text))
    }
    fn link(&self, logical: &str) {
        let path = self.root.join(&logical[1..]);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let _ = symlink("../unit", path);
    }
}

impl Host for Fake {
    fn exists(&self, program: &str) -> bool {
        self.manager == program || (program == units::EARLY_HELD && self.early.get())
    }
    fn run(&mut self, program: &str, arguments: &[&str]) -> io::Result<Finished> {
        let call = format!("{program} {}", arguments.join(" "));
        self.calls.borrow_mut().push(call.clone());
        if self.fail.is_some_and(|fail| call.contains(fail)) {
            return Self::answer(9, "", "injected");
        }
        if TOOLS.contains(&program) {
            return Self::answer(self.package.0, self.package.1, self.package.2);
        }
        match (program, arguments) {
            ("/usr/sbin/nft", ["list", "table", "inet", TABLE]) => match &*self.table.borrow() {
                Some(text) => Self::answer(0, text, ""),
                None => Self::answer(1, "", "absent"),
            },
            ("/usr/sbin/nft", ["list", ..]) => {
                Self::answer(i32::from(self.guard.is_empty()), self.guard, "")
            }
            ("/usr/sbin/nft", [batch]) => {
                let opened = format!("add table inet {TABLE}; delete table inet {TABLE}");
                let replacing = format!("add table inet {TABLE}\ndelete table inet {TABLE}\n");
                assert!(*batch == opened || batch.starts_with(&replacing));
                *self.table.borrow_mut() =
                    (*batch != opened).then(|| batch.replacen("delete", "flush", 1));
                Self::answer(0, "", "")
            }
            ("/usr/sbin/nft", ["-f", path]) => {
                let mut text = fs::read_to_string(self.root.join(&path[1..]))?;
                if self.weaken {
                    text = text.replacen("policy drop;", "policy accept;", 1);
                }
                // Flushing in place keeps a chain that another owner added, and
                // the kernel refuses to move an existing chain to its hook.
                let live = self.table.borrow().clone().unwrap_or_default();
                if live.contains(MOVED) {
                    return Self::answer(1, "", "File exists");
                }
                if live.contains(FOREIGN) {
                    text.push_str(FOREIGN);
                }
                *self.table.borrow_mut() = Some(text);
                Self::answer(0, "", "")
            }
            ("/usr/bin/systemctl", ["is-enabled", ..]) => Self::answer(0, self.enabled, ""),
            ("/usr/bin/systemctl", ["enable", ..]) => {
                self.link(units::BARRIER_LINK);
                self.link(units::WATCH_LINK);
                Self::answer(0, "", "")
            }
            ("/usr/bin/systemctl", ["stop", unit]) => {
                // A unit whose file is gone is unloaded by its own stop.
                let loaded = self.loaded.replace(false);
                Self::answer(if loaded { 0 } else { 5 }, "", unit)
            }
            ("/usr/bin/systemctl", ["start", units::BARRIER]) => {
                self.loaded.replace(true);
                Self::answer(0, "", "")
            }
            ("/usr/bin/systemctl", ["is-active", units::BARRIER]) => Self::answer(
                3,
                if self.loaded.get() || self.stuck {
                    "active\n"
                } else {
                    "inactive\n"
                },
                "",
            ),
            ("/usr/bin/systemctl", ["is-active", manager]) => Self::answer(
                3,
                if *manager == self.failed {
                    self.down
                } else {
                    "active\n"
                },
                "",
            ),
            ("/usr/bin/mv", ["-n", "--", units::EARLY_HELD, units::EARLY]) => {
                self.early.set(false);
                Self::answer(0, "", "")
            }
            ("/usr/bin/networkctl", ["reload"]) => Self::answer(1, "", "not running"),
            ("/usr/bin/systemctl", _) => Self::answer(0, "", ""),
            _ => panic!("unexpected call {call}"),
        }
    }
}

const FOREIGN: &str = "chain foreign { type filter hook input priority 0; policy accept; }\n";
const MOVED: &str = "type filter hook input priority 2147483647";
const GUARD: &str =
    "chain output { policy drop; } chain forward { policy drop; } chain postroute { policy drop; }";

struct Machine {
    _temporary: tempfile::TempDir,
    path: PathBuf,
    root: Root,
}

impl Machine {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().to_owned();
        for directory in [
            "usr/local/bin",
            "usr/local/sbin",
            "etc/systemd/system",
            "var/lib/aegis-install/client",
        ] {
            fs::create_dir_all(path.join(directory)).unwrap();
        }
        let result = Self {
            root: Root::rooted(File::open(&path).unwrap()),
            path,
            _temporary: temporary,
        };
        result.put("/usr/local/bin/aegis-client", "client", 0o755);
        result.put(GUARD_STATE, STATE, 0o600);
        result.put(GUARD_LOCK, "", 0o600);
        result
    }
    fn at(&self, logical: &str) -> PathBuf {
        self.path.join(&logical[1..])
    }
    fn put(&self, logical: &str, text: &str, mode: u32) {
        fs::write(self.at(logical), text).unwrap();
        fs::set_permissions(self.at(logical), fs::Permissions::from_mode(mode)).unwrap();
    }
    fn arm(&self, host: &mut Fake) -> io::Result<()> {
        let source = File::open(self.at("/usr/local/bin/aegis-client")).unwrap();
        arm_with(&self.root, host, &source)
    }
    fn drop_client(&self) {
        fs::remove_file(self.at("/usr/local/bin/aegis-client")).unwrap();
    }
    /// The barrier is complete: table, rules, tool, units, links, requirements.
    fn whole(&self, host: &Fake) -> bool {
        host.table.borrow().is_some()
            && [RULES, TOOL, units::BARRIER_PATH, units::WATCH_PATH]
                .iter()
                .all(|path| self.at(path).is_file())
            && [units::BARRIER_LINK, units::WATCH_LINK]
                .iter()
                .all(|path| self.at(path).is_symlink())
            && units::dropins()
                .iter()
                .all(|f| self.at(&f.path()).is_file())
    }
    fn gone(&self, host: &Fake) -> bool {
        host.table.borrow().is_none()
            && [
                DIRECTORY,
                TOOL,
                units::BARRIER_PATH,
                units::WATCH_PATH,
                units::BARRIER_LINK,
                units::WATCH_LINK,
            ]
            .iter()
            .all(|path| fs::symlink_metadata(self.at(path)).is_err())
            && units::dropins()
                .iter()
                .all(|f| fs::symlink_metadata(self.at(&f.path())).is_err())
    }
}

fn held(decision: io::Result<Decision>) -> bool {
    matches!(decision, Ok(Decision::Hold))
}

/// Another test of this binary may fork while a lock is held; its child keeps
/// the same open file until exec, so an expected free lock is awaited.
fn opens(machine: &Machine, host: &mut Fake) -> bool {
    (0..200).any(|_| {
        if matches!(commit::decide(&machine.root, host), Ok(Decision::Open(_))) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
        false
    })
}

#[test]
fn every_chain_of_the_rendered_table_drops_and_only_guard_accepts_pass() {
    let text = rules::render(STATE.as_bytes());
    assert!(rules::dropping(&text));
    let accepted: Vec<_> = text.lines().filter(|l| l.ends_with("accept")).collect();
    // lo, management replies, DHCPv4, router solicitation and neighbour
    // solicitation/advertisement, in both chains.
    assert_eq!(accepted.len(), 10);
    assert!(text.contains(
        "ct direction reply ct original proto-dst { 22, 2222 } tcp sport { 22, 2222 } accept"
    ));
    assert!(text.contains("oifname \"wan0\""));
    assert!(text.contains("ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept"));
    assert!(!text.contains("dport 547"));
    assert!(text.starts_with(&format!(
        "add table inet {TABLE}\nflush table inet {TABLE}\n"
    )));
    let without = rules::render(STATE.replace("dhcp4=1", "dhcp4=0").as_bytes());
    assert!(rules::dropping(&without) && !without.contains("dport 67"));
    for broken in ["", "armed=1\nmanagement_ports=22\nuplink=wan0\n"] {
        let text = rules::render(broken.as_bytes());
        assert!(rules::dropping(&text));
        assert_eq!(text.lines().filter(|l| l.ends_with("accept")).count(), 6);
    }
}

#[test]
fn a_weaker_live_table_is_not_closed() {
    let text = rules::render(STATE.as_bytes());
    for (from, to) in [
        (
            "hook forward priority 10; policy drop;",
            "hook forward priority 10; policy accept;",
        ),
        ("chain forward {", "chain other {"),
        ("chain output {", "chain outgoing {"),
    ] {
        assert!(text.contains(from));
        assert!(!rules::dropping(&text.replacen(from, to, 1)));
    }
    // Another owner's chain cannot admit what the own chains drop.
    let extra = text.replacen(
        "chain forward {",
        "chain x { type filter hook input priority 0; policy accept; } chain forward {",
        1,
    );
    assert!(rules::dropping(&extra) && !rules::open(&text));
    let moved = text.replacen("hook output", "hook input", 1);
    assert!(!rules::dropping(&moved) && !rules::open(&moved));
    assert!(rules::open(&text.replace("policy drop", "policy accept")));
}

#[test]
fn an_installed_client_or_an_unknown_package_state_keeps_the_barrier() {
    let machine = Machine::new();
    let mut host = Fake::new(&machine.path);
    for state in ["installed", "config-files", "not-installed"] {
        host.package = (0, state, "");
        assert!(held(commit::decide(&machine.root, &mut host)), "{state}");
    }
    machine.drop_client();
    for state in [
        "installed",
        "unpacked",
        "half-installed",
        "half-configured",
        "triggers-awaited",
    ] {
        host.package = (0, state, "");
        assert!(held(commit::decide(&machine.root, &mut host)), "{state}");
    }
    for answer in [
        (0, "", ""),
        (2, "", "dpkg-query: error: parsing file"),
        (1, "", "dpkg-query: error: failed to open package info file"),
        (
            1,
            "installed",
            "dpkg-query: no packages found matching aegis-client",
        ),
        (-1, "", ""),
    ] {
        host.package = answer;
        assert!(
            commit::decide(&machine.root, &mut host).is_err(),
            "{answer:?}"
        );
    }
    for answer in [
        (0, "config-files", ""),
        (0, "not-installed", ""),
        (
            1,
            "",
            "dpkg-query: no packages found matching aegis-client\n",
        ),
    ] {
        host.package = answer;
        assert!(opens(&machine, &mut host), "{answer:?}");
    }
}

#[test]
fn rpm_and_source_installations_use_their_own_evidence() {
    let machine = Machine::new();
    machine.drop_client();
    let mut host = Fake::new(&machine.path);
    host.manager = TOOLS[1];
    host.package = (0, "aegis-client-1-1.x86_64\n", "");
    assert!(held(commit::decide(&machine.root, &mut host)));
    for answer in [(1, "error: rpmdb\n", ""), (1, "", ""), (0, "", "")] {
        host.package = answer;
        assert!(commit::decide(&machine.root, &mut host).is_err());
    }
    host.package = (1, "package aegis-client is not installed\n", "");
    assert!(opens(&machine, &mut host));
    host.manager = "none";
    assert!(opens(&machine, &mut host));
}

#[test]
fn a_guard_that_protects_again_lifts_the_barrier_and_nothing_less_does() {
    let machine = Machine::new();
    let unit = "/etc/systemd/system/aegis-device-egress-guard.service";
    machine.put(unit, "unit", 0o644);
    let mut host = Fake::new(&machine.path);
    host.guard = GUARD;
    host.enabled = "enabled\n";
    assert!(opens(&machine, &mut host));
    host.enabled = "disabled\n";
    assert!(held(commit::decide(&machine.root, &mut host)));
    host.enabled = "enabled\n";
    for weaker in [
        "",
        "chain output { policy drop; } chain forward { policy drop; }",
        "chain output { policy drop; } chain forward { policy drop; } chain postroute { policy accept; }",
        "chain rearm_refusal_output { policy drop; } chain rearm_refusal_forward { policy drop; }",
        "chain output { policy drop; } chain forward { policy drop; } chain other { policy drop; }",
        "chain output { policy accept; } chain forward { policy drop; } chain postroute { policy drop; } chain x { policy drop; }",
    ] {
        host.guard = weaker;
        assert!(held(commit::decide(&machine.root, &mut host)), "{weaker}");
    }
    host.guard = GUARD;
    machine.put(GUARD_STATE, &STATE.replace("armed=1", "armed=0"), 0o600);
    assert!(held(commit::decide(&machine.root, &mut host)));
    machine.put(GUARD_STATE, STATE, 0o600);
    fs::remove_file(machine.at(unit)).unwrap();
    assert!(held(commit::decide(&machine.root, &mut host)));
    machine.put(unit, "unit", 0o644);
    // A recovery holds the same lock between arm and the durable disarm.
    let busy = File::open(machine.at(GUARD_LOCK)).unwrap();
    assert_eq!(unsafe { libc::flock(busy.as_raw_fd(), libc::LOCK_EX) }, 0);
    assert!(held(commit::decide(&machine.root, &mut host)));
    drop(busy);
    assert!(opens(&machine, &mut host));
}

#[test]
fn arm_is_complete_repeatable_and_any_failed_step_refuses() {
    let machine = Machine::new();
    let mut host = Fake::new(&machine.path);
    machine.arm(&mut host).unwrap();
    assert!(machine.whole(&host));
    assert!(host.called("systemctl start aegis-removal-barrier-watch.service"));
    machine.arm(&mut host).unwrap();
    assert!(machine.whole(&host));
    for fail in [
        "daemon-reload",
        "systemctl enable",
        "nft -f",
        "start aegis-removal-barrier.service",
        "start aegis-removal-barrier-watch.service",
        "nft list table inet aegis_removal_barrier",
    ] {
        let machine = Machine::new();
        let mut host = Fake::new(&machine.path);
        host.fail = Some(fail);
        assert!(machine.arm(&mut host).is_err(), "{fail}");
    }
}

#[test]
fn arm_and_supervision_refuse_a_table_that_does_not_close() {
    let machine = Machine::new();
    let mut host = Fake::new(&machine.path);
    host.weaken = true;
    assert!(machine.arm(&mut host).is_err());
    assert!(step(&machine.root, &mut host, &mut None).is_err());
    host.weaken = false;
    assert!(!step(&machine.root, &mut host, &mut None).unwrap());
    assert!(rules::dropping(host.table.borrow().as_ref().unwrap()));
}

#[test]
fn the_tool_and_its_unit_outlive_every_other_part_of_the_release() {
    let machine = Machine::new();
    let mut host = Fake::new(&machine.path);
    machine.arm(&mut host).unwrap();
    fs::remove_file(machine.at(RULES)).unwrap();
    fs::create_dir(machine.at(RULES)).unwrap();
    assert!(release_with(&machine.root, &mut host).is_err());
    assert!(machine.at(TOOL).is_file() && machine.at(units::WATCH_PATH).is_file());
    fs::remove_dir(machine.at(RULES)).unwrap();
    release_with(&machine.root, &mut host).unwrap();
    assert!(machine.gone(&host));
}

#[test]
fn arm_refuses_foreign_names_and_a_missing_guard_state() {
    for (path, kind) in [
        (TOOL, "link"),
        (TOOL, "hard"),
        (units::WATCH_PATH, "link"),
        (RULES, "link"),
    ] {
        let machine = Machine::new();
        fs::create_dir(machine.at(DIRECTORY)).unwrap();
        fs::set_permissions(machine.at(DIRECTORY), fs::Permissions::from_mode(0o700)).unwrap();
        machine.put("/usr/local/bin/other", "other", 0o755);
        if kind == "link" {
            symlink(machine.at("/usr/local/bin/other"), machine.at(path)).unwrap();
        } else {
            fs::hard_link(machine.at("/usr/local/bin/other"), machine.at(path)).unwrap();
        }
        let mut host = Fake::new(&machine.path);
        assert!(machine.arm(&mut host).is_err());
        assert!(host.table.borrow().is_none());
        assert_eq!(
            fs::read(machine.at("/usr/local/bin/other")).unwrap(),
            b"other"
        );
    }
    let machine = Machine::new();
    fs::remove_file(machine.at(GUARD_STATE)).unwrap();
    assert!(machine.arm(&mut Fake::new(&machine.path)).is_err());
}

#[test]
fn an_unfinished_removal_settles_to_a_refusal_with_the_barrier_whole() {
    let machine = Machine::new();
    let mut host = Fake::new(&machine.path);
    machine.arm(&mut host).unwrap();
    assert!(settle_with(&machine.root, &mut host).is_err());
    machine.drop_client();
    host.package = (0, "half-installed", "");
    assert!(settle_with(&machine.root, &mut host).is_err());
    host.package = (2, "", "broken");
    assert!(settle_with(&machine.root, &mut host).is_err());
    assert!(machine.whole(&host));
    host.package = (0, "config-files", "");
    settle_with(&machine.root, &mut host).unwrap();
    assert!(machine.gone(&host));
    settle_with(&machine.root, &mut host).unwrap();
}

#[test]
fn supervision_restores_a_lost_or_weakened_table_and_never_opens_on_errors() {
    let machine = Machine::new();
    let mut host = Fake::new(&machine.path);
    machine.arm(&mut host).unwrap();
    let mut expected = None;
    let closed_text = host.table.borrow().clone();
    for weakened in [
        None,
        Some(String::new()),
        Some(closed_text.clone().unwrap().replacen(
            "\t\toifname \"lo\" accept\n",
            "\t\taccept\n",
            1,
        )),
        Some(
            closed_text
                .clone()
                .unwrap()
                .replacen("policy drop;", "policy accept;", 1),
        ),
    ] {
        assert!(!step(&machine.root, &mut host, &mut expected).unwrap());
        *host.table.borrow_mut() = weakened;
        assert!(!step(&machine.root, &mut host, &mut expected).unwrap());
        assert_eq!(*host.table.borrow(), closed_text);
    }
    machine.drop_client();
    host.package = (2, "", "broken");
    assert!(!step(&machine.root, &mut host, &mut expected).unwrap());
    assert!(machine.whole(&host));
    host.package = (
        1,
        "",
        "dpkg-query: no packages found matching aegis-client\n",
    );
    assert!(step(&machine.root, &mut host, &mut expected).unwrap());
    assert!(machine.gone(&host));
}

/// A table that filters is never deleted: recreating it lets packets pass.
#[test]
fn supervision_redefines_a_filtering_table_in_place() {
    let machine = Machine::new();
    let mut host = Fake::new(&machine.path);
    machine.arm(&mut host).unwrap();
    let closed_text = host.table.borrow().clone().unwrap();
    assert!(!step(&machine.root, &mut host, &mut None).unwrap());
    // Another owner's chain stays beside the own chains.
    *host.table.borrow_mut() = Some(closed_text.clone() + FOREIGN);
    assert!(!step(&machine.root, &mut host, &mut None).unwrap());
    assert!(host.table.borrow().as_ref().unwrap().contains(FOREIGN));
    // A failed reload or listing keeps the table and reports the failure.
    *host.table.borrow_mut() = Some(closed_text.clone());
    for fail in ["nft -f", "nft list table inet aegis_removal_barrier"] {
        host.fail = Some(fail);
        assert!(step(&machine.root, &mut host, &mut None).is_err());
        assert_eq!(*host.table.borrow().as_ref().unwrap(), closed_text);
    }
    host.fail = None;
    // One moved chain: the two others still filter, so nothing is deleted.
    let moved = closed_text.replacen("type filter hook output priority 2147483647", MOVED, 1);
    *host.table.borrow_mut() = Some(moved.clone());
    assert!(step(&machine.root, &mut host, &mut None).is_err());
    assert_eq!(*host.table.borrow().as_ref().unwrap(), moved);
    assert!(!host.called("delete table"));
    // Not one own chain filters and nft refuses to redefine them.
    *host.table.borrow_mut() = Some(moved.replace("policy drop", "policy accept"));
    assert!(!step(&machine.root, &mut host, &mut None).unwrap());
    assert!(host.called("delete table"));
    assert_eq!(*host.table.borrow().as_ref().unwrap(), closed_text);
}

#[test]
fn a_busy_barrier_lock_defers_supervision() {
    let machine = Machine::new();
    let mut host = Fake::new(&machine.path);
    machine.arm(&mut host).unwrap();
    machine.drop_client();
    host.package = (0, "not-installed", "");
    let busy = lock(&machine.root, Duration::ZERO).unwrap().unwrap();
    assert!(!step(&machine.root, &mut host, &mut None).unwrap());
    assert!(machine.whole(&host));
    drop(busy);
    assert!(step(&machine.root, &mut host, &mut None).unwrap());
}

/// A child forked by another thread while the barrier holds its lock keeps a
/// copy of the descriptor until it execs. Before the descriptor was tracked
/// that copy kept the lock after the barrier dropped it, and the next step
/// deferred (seen as `a_busy_barrier_lock_defers_supervision` failing in the
/// parallel test run). The child here waits a second before its exec.
#[test]
fn a_child_forked_while_the_lock_is_held_does_not_keep_it() {
    use std::os::unix::process::CommandExt;
    let machine = Machine::new();
    let mut host = Fake::new(&machine.path);
    machine.arm(&mut host).unwrap();
    let held = lock(&machine.root, Duration::ZERO).unwrap().unwrap();
    let (forked, started) = std::sync::mpsc::channel();
    let spawner = std::thread::spawn(move || {
        let mut command = std::process::Command::new("true");
        unsafe {
            command.pre_exec(|| {
                std::thread::sleep(Duration::from_millis(1000));
                Ok(())
            });
        }
        forked.send(()).unwrap();
        command.status().unwrap()
    });
    started.recv().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    drop(held);
    let again = lock(&machine.root, Duration::ZERO).map(|lock| lock.is_some());
    assert!(spawner.join().unwrap().success());
    assert!(
        matches!(again, Ok(true)),
        "the forked child kept the barrier lock: {again:?}"
    );
}

#[test]
fn an_interrupted_release_continues_to_the_end() {
    for fail in ["nft add table", "daemon-reload", "systemctl reset-failed"] {
        let machine = Machine::new();
        let mut host = Fake::new(&machine.path);
        machine.arm(&mut host).unwrap();
        machine.drop_client();
        host.package = (0, "config-files", "");
        host.failed = units::MANAGERS[2];
        host.fail = Some(fail);
        // A manager that cannot be started must not keep the release open.
        let finished = fail == "systemctl reset-failed";
        assert_eq!(
            step(&machine.root, &mut host, &mut None).is_err(),
            !finished,
            "{fail}"
        );
        host.fail = None;
        if finished {
            assert!(machine.gone(&host));
            continue;
        }
        assert!(machine.at(TOOL).is_file() && machine.at(units::WATCH_PATH).is_file());
        assert!(step(&machine.root, &mut host, &mut None).unwrap());
        assert!(machine.gone(&host), "{fail}");
    }
}

#[test]
fn release_keeps_another_owners_manager_dropin() {
    let machine = Machine::new();
    let mut host = Fake::new(&machine.path);
    machine.arm(&mut host).unwrap();
    let other = "/etc/systemd/system/NetworkManager.service.d/other.conf";
    machine.put(other, "other", 0o644);
    release_with(&machine.root, &mut host).unwrap();
    assert!(!host.called("reset-failed"));
    assert!(machine.gone(&host) && machine.at(other).is_file());
    assert!(!machine
        .at("/etc/systemd/system/systemd-networkd.service.d")
        .exists());
}

#[test]
fn release_starts_only_a_failed_network_manager_after_the_table_is_gone() {
    let machine = Machine::new();
    let mut host = Fake::new(&machine.path);
    machine.arm(&mut host).unwrap();
    host.failed = units::MANAGERS[1];
    release_with(&machine.root, &mut host).unwrap();
    let calls = host.calls.borrow();
    let at = |text: &str| calls.iter().position(|call| call.contains(text)).unwrap();
    assert!(at("nft add table") < at("reset-failed systemd-networkd.service"));
    assert!(at("reset-failed") < at("start --no-block systemd-networkd.service"));
    assert_eq!(calls.iter().filter(|c| c.contains("--no-block")).count(), 1);
}

#[test]
fn release_starts_an_enabled_manager_that_the_boot_could_not_start() {
    for (down, enabled, started) in [
        ("failed\n", "disabled\n", true),
        ("inactive\n", "enabled\n", true),
        ("inactive\n", "disabled\n", false),
        ("activating\n", "enabled\n", false),
    ] {
        let machine = Machine::new();
        let mut host = Fake::new(&machine.path);
        machine.arm(&mut host).unwrap();
        host.failed = units::MANAGERS[0];
        host.down = down;
        host.enabled = enabled;
        release_with(&machine.root, &mut host).unwrap();
        assert_eq!(host.called("start --no-block"), started, "{down}{enabled}");
    }
}

#[test]
fn a_release_killed_after_the_unit_stop_still_finishes() {
    let machine = Machine::new();
    let mut host = Fake::new(&machine.path);
    machine.arm(&mut host).unwrap();
    fs::remove_file(machine.at(RULES)).unwrap();
    fs::create_dir(machine.at(RULES)).unwrap();
    assert!(release_with(&machine.root, &mut host).is_err());
    assert!(!host.loaded.get());
    fs::remove_dir(machine.at(RULES)).unwrap();
    release_with(&machine.root, &mut host).unwrap();
    assert!(machine.gone(&host));
    host.stuck = true;
    assert!(release_with(&machine.root, &mut host).is_err());
}

/// networkd sends DHCP through a packet socket, so the default that a generic
/// dracut image leaves in /run must be out of its way before it starts.
#[test]
fn a_static_uplink_holds_the_early_dhcp_default_inside_the_barrier_unit() {
    let hold = format!(
        "ExecStartPost=-/usr/bin/mv -f -- {} {}\n",
        units::EARLY,
        units::EARLY_HELD
    );
    assert_eq!(
        units::EARLY,
        "/run/systemd/network/zzzz-dracut-default.network"
    );
    // networkd reads only names that end in .network.
    assert!(
        units::EARLY_HELD.starts_with(units::EARLY) && !units::EARLY_HELD.ends_with(".network")
    );
    let fixed = STATE.replace("dhcp4=1", "dhcp4=0");
    for (state, held) in [
        (STATE.to_owned(), false),
        (fixed.replace("dhcp6=0", "dhcp6=1"), false),
        (fixed.clone(), true),
        (fixed.replace("armed=1", "armed=0"), true),
        ("dhcp4=1\n".to_owned(), true),
    ] {
        let machine = Machine::new();
        machine.put(GUARD_STATE, &state, 0o600);
        let mut host = Fake::new(&machine.path);
        machine.arm(&mut host).unwrap();
        let unit = fs::read_to_string(machine.at(units::BARRIER_PATH)).unwrap();
        assert_eq!(unit.contains(&hold), held, "{state}");
        // The table is loaded first; the install section stays last.
        assert!(!held || unit.find("ExecStart=").unwrap() < unit.find(&hold).unwrap());
        assert!(unit.ends_with("\n[Install]\nWantedBy=sysinit.target\n"));
        assert_eq!(unit.matches("[Service]").count(), 1);
    }
    for dropin in units::dropins() {
        assert!(dropin
            .text
            .contains("Requires=aegis-removal-barrier.service"));
        assert!(dropin.text.contains("After=aegis-removal-barrier.service"));
    }
}

#[test]
fn release_returns_the_early_default_before_any_manager_starts() {
    let machine = Machine::new();
    let mut host = Fake::new(&machine.path);
    machine.arm(&mut host).unwrap();
    host.early.set(true);
    host.failed = units::MANAGERS[1];
    release_with(&machine.root, &mut host).unwrap();
    assert!(machine.gone(&host) && !host.early.get());
    {
        let calls = host.calls.borrow();
        let at = |text: &str| calls.iter().position(|call| call.contains(text)).unwrap();
        assert!(at("nft add table") < at("/usr/bin/mv -n"));
        assert!(at("stop aegis-removal-barrier.service") < at("/usr/bin/mv -n"));
        assert!(at("/usr/bin/mv -n") < at("networkctl reload"));
        assert!(at("networkctl reload") < at("reset-failed systemd-networkd.service"));
    }
    // Nothing was held: nothing is moved or reloaded. A failed return still opens.
    for fail in ["/usr/bin/mv", "networkctl"] {
        let machine = Machine::new();
        let mut host = Fake::new(&machine.path);
        machine.arm(&mut host).unwrap();
        release_with(&machine.root, &mut host).unwrap();
        assert!(!host.called("/usr/bin/mv") && !host.called("networkctl"));
        machine.arm(&mut host).unwrap();
        host.early.set(true);
        host.fail = Some(fail);
        release_with(&machine.root, &mut host).unwrap();
        assert!(machine.gone(&host));
    }
}
