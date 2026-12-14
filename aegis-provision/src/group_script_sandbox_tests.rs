//! Review SC-1, SC-2 and SC-5: the host scripts run for real in a sandbox.
//! System paths move under a temporary root and the system tools (systemctl,
//! ufw, firewall-cmd, nft, useradd, ...) are stubs that log every call and
//! answer from flag files. Linux only: GNU `stat -c` and util-linux `flock`.
use super::{script, HostSpec, VerifiedServer};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const GROUP: &str = "group-1";

const STUBS: &[(&str, &str)] = &[
    (
        "systemctl",
        r#"echo "systemctl $*" >> "$R/log"
case "$1" in
  cat) [ -e "$R/unit-exists" ] ;;
  is-active) [ ! -e "$R/inactive" ] ;;
  restart) [ ! -e "$R/fail-restart" ] ;;
  *) exit 0 ;;
esac"#,
    ),
    (
        "ufw",
        r#"echo "ufw $*" >> "$R/log"
case "$1" in
  status) if [ -e "$R/ufw-active" ]; then echo 'Status: active'; fi ;;
  show) cat "$R/ufw-added" 2>/dev/null || true ;;
esac
exit 0"#,
    ),
    (
        "firewall-cmd",
        r#"echo "firewall-cmd $*" >> "$R/log"
case "$*" in *--query-port=*) [ -e "$R/firewalld-query-error" ] && exit 2 ;; esac
case "$*" in
  *--state*) [ -e "$R/firewalld" ] ;;
  *--get-default-zone*) echo public ;;
  *--get-zone-of-interface=eth9*) cat "$R/firewalld-iface-zone" 2>/dev/null ;;
  *--get-zone-of-interface=*) exit 1 ;;
  *--permanent*--query-port=*) grep -qxF -- "${*##*--query-port=}" "$R/firewalld-perm" 2>/dev/null || exit 1 ;;
  *--query-port=*) grep -qxF -- "${*##*--query-port=}" "$R/firewalld-open" 2>/dev/null || exit 1 ;;
  *--add-port=*/udp*) [ ! -e "$R/fail-udp" ] ;;
  *) exit 0 ;;
esac"#,
    ),
    (
        "nft",
        r#"echo "nft $*" >> "$R/log"
case "$1" in
  list) cat "$R/nft-ruleset" 2>/dev/null || true ;;
  -a) cat "$R/nft-chain" 2>/dev/null || true ;;
esac
exit 0"#,
    ),
    (
        "ip",
        r#"[ -e "$R/default-dev" ] && echo "default via 10.0.2.2 dev $(cat "$R/default-dev") proto dhcp metric 100"
exit 0"#,
    ),
    (
        "useradd",
        r#"echo "useradd $*" >> "$R/log"; touch "$R/user""#,
    ),
    (
        "userdel",
        r#"echo "userdel $*" >> "$R/log"; rm -f "$R/user""#,
    ),
    (
        "id",
        r#"if [ "$1" = -u ] && [ "$2" = aegis-group ]; then [ -e "$R/user" ] || exit 1; echo 990; exit 0; fi
exec /usr/bin/id "$@""#,
    ),
    (
        "getent",
        r#"[ "$1" = group ] && [ "$2" = aegis-group ] && [ -e "$R/user" ]"#,
    ),
    ("chown", "exit 0"),
    ("sleep", "exit 0"),
    ("sync", "exit 0"),
    (
        "install",
        r#"set -- "$@" --end; skip=0
for a in "$@"; do
  shift
  if [ "$a" = --end ]; then break; fi
  if [ $skip = 1 ]; then skip=0; continue; fi
  case $a in -o|-g) skip=1 ;; *) set -- "$@" "$a" ;; esac
done
exec /usr/bin/install "$@""#,
    ),
];

/// A stand-in server binary: makes the state directory, prints its facts.
const FAKE_SERVER: &str =
    "#!/bin/sh\nmkdir -p \"$4/state/incoming\"\necho '{\"server_id\":\"s1\"}'\n";

struct Sandbox {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        for sub in ["bin", "systemd", "stage"] {
            std::fs::create_dir(root.join(sub)).unwrap();
        }
        std::fs::set_permissions(root.join("stage"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        for (name, body) in STUBS {
            let path = root.join("bin").join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self { _dir: dir, root }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn flag(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).unwrap();
    }

    fn stage(&self) -> String {
        self.path("stage").display().to_string()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.path("log")).unwrap_or_default()
    }

    /// The script with its system paths moved under the sandbox root.
    fn local(&self, text: &str) -> String {
        let r = self.root.display();
        text.replace("/opt/aegis-group", &format!("{r}/opt"))
            .replace("/etc/aegis-group", &format!("{r}/etc-group"))
            .replace("/etc/aegis-own", &format!("{r}/etc-own"))
            .replace("/etc/systemd/system/", &format!("{r}/systemd/"))
            .replace("/run/aegis-group.lock", &format!("{r}/lock"))
    }

    fn run(&self, text: &str) -> (bool, String, String) {
        let mut child = Command::new("/bin/sh")
            .arg("-s")
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.path("bin").display()),
            )
            .env("R", &self.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(self.local(text).as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// An installed host as `prepare` leaves it, without running prepare.
    fn installed(&self, group: &str, build: u64, binary: &str, firewall_own: &str) {
        let opt = self.path("opt");
        std::fs::create_dir_all(opt.join("bin")).unwrap();
        std::fs::create_dir_all(self.path("etc-group/state/incoming")).unwrap();
        std::fs::write(opt.join("bin/aegis-server"), binary).unwrap();
        std::fs::set_permissions(
            opt.join("bin/aegis-server"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::write(opt.join("build"), format!("{build}\n")).unwrap();
        std::fs::write(
            opt.join("install"),
            format!("group={group}\nserver=s1\nuser_created=1\n"),
        )
        .unwrap();
        std::fs::write(opt.join("firewall.own"), firewall_own).unwrap();
        std::fs::write(opt.join("firewall"), "fw\n").unwrap();
        std::fs::write(self.path("systemd/aegis-group.service"), "unit").unwrap();
        self.flag("user", "");
    }

    fn upload(&self, name: &str, bytes: &[u8]) {
        std::fs::write(self.path("stage").join(name), bytes).unwrap();
    }
}

fn uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    let probe = std::env::temp_dir().join(format!("aegis-uid-{}", std::process::id()));
    std::fs::write(&probe, b"").unwrap();
    let uid = std::fs::metadata(&probe).unwrap().uid();
    let _ = std::fs::remove_file(&probe);
    uid
}

fn spec() -> HostSpec {
    serde_json::from_str(
        r#"{"server_id": "s1", "host": "192.0.2.10", "user": "root",
            "identity_file": "/tmp/k", "fingerprint": "SHA256:abc",
            "listen": "0.0.0.0:24434", "outer_name": "a.example", "inner_name": "s1.group"}"#,
    )
    .unwrap()
}

fn server(binary: &[u8], build: u64) -> VerifiedServer {
    VerifiedServer {
        binary: binary.to_vec(),
        sha256: hex::encode(Sha256::digest(binary)),
        arch: std::env::consts::ARCH.to_owned(),
        build,
    }
}

fn prepare(sandbox: &Sandbox) -> (bool, String, String) {
    sandbox.upload("aegis-server", FAKE_SERVER.as_bytes());
    sandbox.upload("owner.json", b"{}");
    let text = script::prepare(
        GROUP,
        &spec(),
        &server(FAKE_SERVER.as_bytes(), 1),
        &sandbox.stage(),
        uid(),
    )
    .unwrap();
    sandbox.run(&text)
}

const NFT_CHAIN: &str = "table inet filter {
\tchain input { # handle 1
\t\ttype filter hook input priority filter; policy drop;
\t\ttcp dport 24434 accept # handle 3
\t\ttcp dport 24434 accept comment \"aegis-group\" # handle 7
\t\tudp dport 24434 accept comment \"aegis-group\" # handle 8
\t\ttcp dport 22 accept comment \"aegis-group\" # handle 9
\t}
}
";

#[test]
fn group_wipe_takes_only_its_own_nft_rules() {
    let sandbox = Sandbox::new();
    sandbox.installed(GROUP, 1, "old", "nft inet filter input 24434\n");
    sandbox.flag("nft-chain", NFT_CHAIN);
    let (ok, out, err) = sandbox.run(&script::wipe(GROUP, "s1").unwrap());
    assert!(ok, "{err}");
    assert!(out.contains("REMOVED="));
    let log = sandbox.log();
    assert!(
        log.contains("nft delete rule inet filter input handle 7"),
        "{log}"
    );
    assert!(
        log.contains("nft delete rule inet filter input handle 8"),
        "{log}"
    );
    // Another service's rule on the same port and a tagged rule on another
    // port stay.
    assert!(!log.contains("handle 3"), "{log}");
    assert!(!log.contains("handle 9"), "{log}");
    assert!(log.contains("userdel aegis-group"));
    assert!(!sandbox.path("opt").exists());
}

#[test]
fn group_wipe_refuses_a_host_of_another_group_or_server() {
    let sandbox = Sandbox::new();
    sandbox.installed("group-2", 1, "old", "");
    let (ok, _, err) = sandbox.run(&script::wipe(GROUP, "s1").unwrap());
    assert!(!ok);
    assert!(err.contains("another group or server"), "{err}");
    assert!(!sandbox.log().contains("systemctl disable"));
    assert!(sandbox.path("opt/bin/aegis-server").exists());
    assert!(sandbox.path("user").exists());
    let sandbox = Sandbox::new();
    sandbox.installed(GROUP, 1, "old", "");
    let (ok, _, err) = sandbox.run(&script::wipe(GROUP, "s2").unwrap());
    assert!(!ok, "{err}");
    // No receipt: refused as well, nothing removed.
    let bare = Sandbox::new();
    std::fs::create_dir_all(bare.path("opt/bin")).unwrap();
    let (ok, _, err) = bare.run(&script::wipe(GROUP, "s1").unwrap());
    assert!(!ok);
    assert!(err.contains("no group install here"), "{err}");
    assert!(bare.path("opt/bin").exists());
}

#[test]
fn group_wipe_keeps_a_user_the_install_did_not_create() {
    let sandbox = Sandbox::new();
    sandbox.installed(GROUP, 1, "old", "");
    std::fs::write(
        sandbox.path("opt/install"),
        format!("group={GROUP}\nserver=s1\n"),
    )
    .unwrap();
    let (ok, _, err) = sandbox.run(&script::wipe(GROUP, "s1").unwrap());
    assert!(ok, "{err}");
    assert!(!sandbox.log().contains("userdel"));
}

#[test]
fn group_prepare_leaves_a_ufw_rule_that_was_there() {
    let sandbox = Sandbox::new();
    sandbox.flag("ufw-active", "");
    sandbox.flag("ufw-added", "ufw allow 24434/tcp\n");
    let (ok, out, err) = prepare(&sandbox);
    assert!(ok, "{err}");
    assert!(out.contains("FIREWALL=ufw"), "{out}");
    let log = sandbox.log();
    assert!(log.contains("ufw allow 24434/udp"), "{log}");
    assert!(!log.contains("ufw allow 24434/tcp"), "{log}");
    assert_eq!(
        std::fs::read_to_string(sandbox.path("opt/firewall.own")).unwrap(),
        "ufw 24434/udp\n"
    );
    let receipt = std::fs::read_to_string(sandbox.path("opt/install")).unwrap();
    assert_eq!(
        receipt,
        format!("group={GROUP}\nserver=s1\nuser_created=1\n")
    );

    let (ok, _, err) = sandbox.run(&script::wipe(GROUP, "s1").unwrap());
    assert!(ok, "{err}");
    let log = sandbox.log();
    assert!(log.contains("ufw --force delete allow 24434/udp"), "{log}");
    assert!(!log.contains("delete allow 24434/tcp"), "{log}");
}

#[test]
fn group_prepare_failure_takes_back_what_it_opened() {
    let sandbox = Sandbox::new();
    sandbox.flag("firewalld", "");
    sandbox.flag("fail-udp", "");
    let (ok, _, err) = prepare(&sandbox);
    assert!(!ok);
    assert!(err.contains("the install on this host was undone"), "{err}");
    let log = sandbox.log();
    // The TCP port opened before the failure is closed again, in the zone it
    // was opened in, permanent and runtime, without a reload.
    assert!(
        log.contains("--permanent --zone=public --remove-port=24434/tcp"),
        "{log}"
    );
    assert!(
        log.contains("--quiet --zone=public --remove-port=24434/tcp"),
        "{log}"
    );
    assert!(!log.contains("--reload"), "{log}");
    assert!(log.contains("userdel aegis-group"));
    assert!(!sandbox.path("opt").exists());
    assert!(!sandbox.path("etc-group").exists());
    assert!(!sandbox.path("systemd/aegis-group.service").exists());
}

#[test]
fn group_prepare_leaves_a_firewalld_port_that_was_open() {
    let sandbox = Sandbox::new();
    sandbox.flag("firewalld", "");
    sandbox.flag("firewalld-open", "24434/tcp\n");
    sandbox.flag("firewalld-perm", "24434/tcp\n");
    let (ok, _, err) = prepare(&sandbox);
    assert!(ok, "{err}");
    assert_eq!(
        std::fs::read_to_string(sandbox.path("opt/firewall.own")).unwrap(),
        "firewalld public 24434/udp permanent\nfirewalld public 24434/udp runtime\n"
    );
}

/// Review r2: a port open only at runtime (or only permanently) stays as it
/// was; the install records and later removes only the half it added, in the
/// zone of the default-route interface.
#[test]
fn group_firewalld_runtime_and_permanent_are_owned_apart() {
    let sandbox = Sandbox::new();
    sandbox.flag("firewalld", "");
    sandbox.flag("default-dev", "eth9");
    sandbox.flag("firewalld-iface-zone", "internal\n");
    sandbox.flag("firewalld-open", "24434/tcp\n");
    sandbox.flag("firewalld-perm", "24434/udp\n");
    let (ok, _, err) = prepare(&sandbox);
    assert!(ok, "{err}");
    let own = std::fs::read_to_string(sandbox.path("opt/firewall.own")).unwrap();
    assert_eq!(
        own,
        "firewalld internal 24434/tcp permanent\nfirewalld internal 24434/udp runtime\n"
    );
    std::fs::write(sandbox.path("log"), "").unwrap();
    let (ok, _, err) = sandbox.run(&script::wipe(GROUP, "s1").unwrap());
    assert!(ok, "{err}");
    let log = sandbox.log();
    assert!(
        log.contains("--permanent --zone=internal --remove-port=24434/tcp"),
        "{log}"
    );
    assert!(
        log.contains("--quiet --zone=internal --remove-port=24434/udp"),
        "{log}"
    );
    assert!(
        !log.contains("--quiet --zone=internal --remove-port=24434/tcp"),
        "{log}"
    );
    assert!(
        !log.contains("--permanent --zone=internal --remove-port=24434/udp"),
        "{log}"
    );
    assert!(!log.contains("zone=public"), "{log}");
}

#[test]
fn group_clean_check_refuses_an_account_or_unit_already_there() {
    let sandbox = Sandbox::new();
    sandbox.flag("user", "");
    let (ok, _, err) = prepare(&sandbox);
    assert!(!ok);
    assert!(err.contains("aegis-group account is already here"), "{err}");
    assert!(!sandbox.log().contains("useradd"));
    assert!(sandbox.path("user").exists(), "the account is not touched");

    let sandbox = Sandbox::new();
    sandbox.flag("unit-exists", "");
    let (ok, _, err) = prepare(&sandbox);
    assert!(!ok);
    assert!(err.contains("unit aegis-group.service"), "{err}");

    let sandbox = Sandbox::new();
    std::fs::write(sandbox.path("systemd/aegis-group.service"), "x").unwrap();
    let (ok, _, _) = prepare(&sandbox);
    assert!(!ok);
    assert_eq!(
        std::fs::read_to_string(sandbox.path("systemd/aegis-group.service")).unwrap(),
        "x",
        "a unit already there is neither replaced nor removed"
    );
}

fn update(sandbox: &Sandbox, binary: &[u8], build: u64) -> (bool, String, String) {
    sandbox.upload("aegis-server", binary);
    let text = script::update(
        GROUP,
        "s1",
        &server(binary, build),
        &sandbox.stage(),
        uid(),
        false,
    )
    .unwrap();
    sandbox.run(&text)
}

fn binary(sandbox: &Sandbox) -> String {
    std::fs::read_to_string(sandbox.path("opt/bin/aegis-server")).unwrap()
}

fn build(sandbox: &Sandbox) -> String {
    std::fs::read_to_string(sandbox.path("opt/build"))
        .unwrap()
        .trim()
        .to_owned()
}

#[test]
fn group_update_rolls_back_when_restart_fails() {
    let sandbox = Sandbox::new();
    sandbox.installed(GROUP, 3, "old", "");
    sandbox.flag("fail-restart", "");
    let (ok, out, err) = update(&sandbox, b"new", 4);
    assert!(ok, "{err}");
    assert!(out.contains("ROLLED_BACK=3"), "{out} {err}");
    assert_eq!(binary(&sandbox), "old");
    assert_eq!(build(&sandbox), "3");
    assert!(!sandbox.path("opt/update").exists());
}

#[test]
fn group_update_reports_a_rollback_that_does_not_come_up() {
    let sandbox = Sandbox::new();
    sandbox.installed(GROUP, 3, "old", "");
    sandbox.flag("inactive", "");
    let (ok, out, err) = update(&sandbox, b"new", 4);
    assert!(!ok, "{out}");
    assert!(err.contains("does not stay active"), "{err}");
    assert_eq!(binary(&sandbox), "old");
}

#[test]
fn group_update_finishes_an_update_cut_off_half_way() {
    let sandbox = Sandbox::new();
    // Cut off after the build receipt was written, before the step ended.
    sandbox.installed(GROUP, 4, "bad", "");
    std::fs::write(sandbox.path("opt/bin/aegis-server.prev"), "old").unwrap();
    std::fs::write(sandbox.path("opt/update"), "from=3\nto=4\n").unwrap();
    let (ok, out, err) = update(&sandbox, b"newer", 5);
    assert!(ok, "{err}");
    assert!(err.contains("rolled back to build 3"), "{err}");
    // The comparison used build 3, the build that really ran.
    assert!(out.contains("UPDATED=3->5"), "{out}");
    assert_eq!(binary(&sandbox), "newer");
    assert_eq!(build(&sandbox), "5");
    assert!(!sandbox.path("opt/update").exists());
}

#[test]
fn group_update_refuses_without_a_build_receipt() {
    let sandbox = Sandbox::new();
    sandbox.installed(GROUP, 3, "old", "");
    std::fs::remove_file(sandbox.path("opt/build")).unwrap();
    let (ok, _, err) = update(&sandbox, b"new", 1);
    assert!(!ok);
    assert!(err.contains("build receipt missing"), "{err}");
    assert_eq!(binary(&sandbox), "old");
    std::fs::write(sandbox.path("opt/build"), "x\n").unwrap();
    let (ok, _, err) = update(&sandbox, b"new", 1);
    assert!(!ok);
    assert!(err.contains("build receipt unreadable"), "{err}");
}

#[test]
fn group_update_refuses_another_group() {
    let sandbox = Sandbox::new();
    sandbox.installed("group-2", 3, "old", "");
    let (ok, _, err) = update(&sandbox, b"new", 4);
    assert!(!ok);
    assert!(err.contains("another group or server"), "{err}");
    assert_eq!(binary(&sandbox), "old");
}

/// Review r2 N-3: a cut after the new build number is written, before the
/// update journal goes, brings back the old binary with its own number.
#[test]
fn group_update_cut_after_the_new_number_keeps_binary_and_number_together() {
    let sandbox = Sandbox::new();
    sandbox.installed(GROUP, 3, "old", "");
    sandbox.upload("aegis-server", b"new");
    let text = script::update(
        GROUP,
        "s1",
        &server(b"new", 4),
        &sandbox.stage(),
        uid(),
        false,
    )
    .unwrap();
    let point = "rm -f $U /opt/aegis-group/bin/aegis-server.prev";
    assert!(text.contains(point));
    let (ok, _, err) = sandbox.run(&text.replace(point, &format!("exit 17\n{point}")));
    assert!(!ok);
    assert!(err.contains("cut off and rolled back"), "{err}");
    assert_eq!(binary(&sandbox), "old");
    assert_eq!(build(&sandbox), "3");
    assert!(!sandbox.path("opt/update").exists());
    // The next update starts from a consistent host (with a new stage: the
    // rollback removed the old one).
    if !sandbox.path("stage").exists() {
        std::fs::create_dir(sandbox.path("stage")).unwrap();
        std::fs::set_permissions(
            sandbox.path("stage"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    let (ok, out, err) = update(&sandbox, b"new", 4);
    assert!(ok, "{err}");
    assert!(out.contains("UPDATED=3->4"), "{out}");
    assert_eq!(build(&sandbox), "4");
}

/// Review r2 N-1: only the permanent rule is there; the runtime port is
/// opened (and owned) on its own.
#[test]
fn group_firewalld_opens_runtime_when_only_permanent_is_open() {
    let sandbox = Sandbox::new();
    sandbox.flag("firewalld", "");
    sandbox.flag("firewalld-perm", "24434/tcp\n24434/udp\n");
    let (ok, out, err) = prepare(&sandbox);
    assert!(ok, "{err}");
    let log = sandbox.log();
    assert!(
        log.contains("--quiet --zone=public --add-port=24434/tcp"),
        "{log}"
    );
    assert!(
        log.contains("--quiet --zone=public --add-port=24434/udp"),
        "{log}"
    );
    assert!(
        !log.contains("--permanent --zone=public --add-port"),
        "{log}"
    );
    assert!(out.contains("FIREWALL=firewalld"), "{out}");
    assert_eq!(
        std::fs::read_to_string(sandbox.path("opt/firewall.own")).unwrap(),
        "firewalld public 24434/tcp runtime\nfirewalld public 24434/udp runtime\n"
    );
}

/// Review r2 SC-1: a query that fails is not taken for "not open".
#[test]
fn group_firewalld_query_error_stops_the_install() {
    let sandbox = Sandbox::new();
    sandbox.flag("firewalld", "");
    sandbox.flag("firewalld-query-error", "");
    let (ok, _, err) = prepare(&sandbox);
    assert!(!ok);
    assert!(
        err.contains("could not say whether 24434/tcp is open"),
        "{err}"
    );
    assert!(!sandbox.log().contains("--add-port"));
    assert!(!sandbox.path("opt").exists());
}

/// Review r3 R3-2: a cut after the journal and the old binary are gone (the
/// update had finished) keeps the new binary with the new number and does not
/// claim a rollback.
#[test]
fn group_update_cut_after_it_finished_keeps_the_new_pair() {
    let sandbox = Sandbox::new();
    sandbox.installed(GROUP, 3, "old", "");
    sandbox.upload("aegis-server", b"new");
    let text = script::update(
        GROUP,
        "s1",
        &server(b"new", 4),
        &sandbox.stage(),
        uid(),
        false,
    )
    .unwrap();
    let point = "rm -f $U /opt/aegis-group/bin/aegis-server.prev\n";
    assert!(text.contains(point));
    let (ok, _, err) = sandbox.run(&text.replace(point, &format!("{point}exit 17\n")));
    assert!(!ok);
    assert!(
        err.contains("cut off after it finished; build 4 stays"),
        "{err}"
    );
    assert!(!err.contains("rolled back"), "{err}");
    assert_eq!(binary(&sandbox), "new");
    assert_eq!(build(&sandbox), "4");
    assert!(!sandbox.path("opt/update").exists());
    // Review r4: the stage goes in this case too.
    assert!(!sandbox.path("stage").exists());
}

/// Review r3 R3-3: a `firewall.own` line of an earlier install (zone and port,
/// no half) is still taken back, both halves.
#[test]
fn group_wipe_takes_back_an_old_firewalld_line() {
    let sandbox = Sandbox::new();
    sandbox.installed(GROUP, 1, "old", "firewalld public 24434/udp\n");
    sandbox.flag("firewalld", "");
    let (ok, _, err) = sandbox.run(&script::wipe(GROUP, "s1").unwrap());
    assert!(ok, "{err}");
    let log = sandbox.log();
    assert!(
        log.contains("--permanent --zone=public --remove-port=24434/udp"),
        "{log}"
    );
    assert!(
        log.contains("--quiet --zone=public --remove-port=24434/udp"),
        "{log}"
    );
}
