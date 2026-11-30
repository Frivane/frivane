use super::*;
use crate::runtime::{digest, tests::Fixture};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};

const HELPER: &str = "/usr/lib/aegis/initrd-policy/aegis_initrd_policy.py";
const DRIVER: &str = r#"import contextlib, fcntl, json, os, pathlib, subprocess, sys
sys.path.insert(0, os.environ['WRITER_LIBRARY'])
import aegis_initrd_policy as policy
policy.__file__ = __file__
root = pathlib.Path(os.environ['WRITER_ROOT'])
mode = os.environ['WRITER_MODE']
paths = json.loads(os.environ['WRITER_LOCKS'])
fds = [os.open(root / path[1:], os.O_RDONLY) for path in paths]
fds.append(os.open(root / os.environ['WRITER_STATE'][1:], os.O_RDONLY))
for index, fd in enumerate(fds[:3]):
    if mode != 'unlocked' or index != 2:
        fcntl.flock(fd, fcntl.LOCK_SH if mode == 'shared' and index == 2 else fcntl.LOCK_EX)
with contextlib.ExitStack() as stack:
    if mode == 'unsealed':
        source = os.open(__file__, os.O_RDONLY)
        proof = os.memfd_create('aegis-removal-writer-v1', os.MFD_ALLOW_SEALING)
        os.fchmod(proof, 0o400)
        os.write(proof, json.dumps({'schema':'aegis_boot_policy_writer_v1', 'pid':os.getpid(), 'source_fd':source}).encode())
    elif mode != 'missing':
        stack.enter_context(policy.removal_writer_source())
    child = None
    if mode.startswith('native'):
        image = os.memfd_create('native-writer-fixture', os.MFD_ALLOW_SEALING)
        os.fchmod(image, 0o500)
        os.write(image, (root / 'source.elf').read_bytes())
        if mode != 'native-unsealed':
            fcntl.fcntl(image, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        child = subprocess.Popen(['/proc/self/fd/' + str(image), 'profile', 'boot-policy-removal', 'admit-bound', '--channel-fd', str(fds[1])],
            pass_fds=(image, *fds), stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        assert child.stdout.readline() == b'ready\n'
        for fd in fds: os.close(fd)
        fds = []
    print('ready', flush=True)
    for line in sys.stdin:
        action = line.strip()
        if action == 'unlink':
            os.unlink(__file__)
        elif action == 'release':
            for fd in fds: os.close(fd)
            fds = []
            if child is not None:
                child.stdin.close()
                child.wait(timeout=5)
        elif action == 'replace-proof':
            os.memfd_create('aegis-removal-writer-v1', os.MFD_ALLOW_SEALING)
        elif action == 'exit':
            break
        print('done', flush=True)
"#;

struct Writer {
    child: Child,
    output: BufReader<std::process::ChildStdout>,
    fixture: Fixture,
}

impl Writer {
    fn start(mode: &str, action: &str) -> Self {
        let fixture = crate::runtime::tests::held_tests::ready();
        fixture.put(HELPER, DRIVER.as_bytes(), 0o755);
        let mut owner: serde_json::Value =
            serde_json::from_slice(&std::fs::read(fixture.path(state::MANIFEST)).unwrap()).unwrap();
        // Rebind the fixture before any writer exists. Only the source bytes
        // and test UID/PID1 substitute for installed system state.
        owner["owned"][HELPER] = digest(DRIVER.as_bytes()).into();
        owner.as_object_mut().unwrap().remove("removal_runtime");
        fixture.put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap(), 0o600);
        let image = File::open(fixture.path("/source.elf")).unwrap();
        fixture
            .provision(&image, &super::super::hash(&image).unwrap())
            .unwrap();
        let library = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../scripts/lib")
            .canonicalize()
            .unwrap();
        let mut child = Command::new("/usr/bin/python3")
            .args(["-I", "-B"])
            .arg(fixture.path(HELPER))
            .arg(action)
            .env("WRITER_LIBRARY", library)
            .env("WRITER_ROOT", fixture.path("/"))
            .env("WRITER_MODE", mode)
            .env("WRITER_STATE", state::GUARD)
            .env(
                "WRITER_LOCKS",
                serde_json::to_string(crate::lease::LOCKS).unwrap(),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        assert_eq!(line, "ready\n");
        Self {
            child,
            output,
            fixture,
        }
    }

    fn process(&self) -> Process {
        Process::open(&self.fixture.root(), self.child.id() as i32).unwrap()
    }

    fn command(&mut self, command: &str) {
        writeln!(self.child.stdin.as_mut().unwrap(), "{command}").unwrap();
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        assert_eq!(line, "done\n");
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn live_pinned_helper_requires_the_three_exclusive_ofds_and_source_proof() {
    let writer = Writer::start("normal", "uninstall");
    assert!(find(&writer.fixture.root()).unwrap());
    assert!(writer.process().helper_path().is_ok());
    for mode in ["shared", "unlocked", "missing", "unsealed"] {
        let bad = Writer::start(mode, "uninstall");
        assert!(!find(&bad.fixture.root()).unwrap(), "{mode}");
    }
}

#[test]
fn exact_inverse_action_and_source_bytes_are_required() {
    let bad = Writer::start("normal", "apply");
    assert!(!find(&bad.fixture.root()).unwrap());
    let writer = Writer::start("normal", "rollback");
    assert!(find(&writer.fixture.root()).unwrap());
    std::fs::write(writer.fixture.path(HELPER), b"changed").unwrap();
    assert!(!find(&writer.fixture.root()).unwrap());
}

#[test]
fn unlinked_source_remains_authenticated_but_duplicate_proof_refuses() {
    let mut writer = Writer::start("normal", "uninstall");
    writer.command("unlink");
    assert!(find(&writer.fixture.root()).unwrap());
    writer.command("replace-proof");
    assert!(!find(&writer.fixture.root()).unwrap());
}

#[test]
fn guard_and_owner_replacement_refuse_recognition() {
    let writer = Writer::start("normal", "uninstall");
    writer.fixture.put(crate::lease::LOCKS[1], b"", 0o600);
    assert!(!find(&writer.fixture.root()).unwrap());
    let writer = Writer::start("normal", "uninstall");
    let mut owner: serde_json::Value =
        serde_json::from_slice(&std::fs::read(writer.fixture.path(state::MANIFEST)).unwrap())
            .unwrap();
    owner["owned"][HELPER] = "0".repeat(64).into();
    writer
        .fixture
        .put(state::MANIFEST, &serde_json::to_vec(&owner).unwrap(), 0o600);
    assert!(find(&writer.fixture.root()).is_err());
}

#[test]
fn wait_never_loans_and_keeps_the_callers_original_ofd_after_release() {
    let mut writer = Writer::start("normal", "uninstall");
    let root = writer.fixture.root();
    let guard = root.open(crate::lease::LOCKS[1]).unwrap();
    assert!(wait_with(&root, guard.as_raw_fd(), Duration::from_millis(10)).is_err());
    writer.command("release");
    assert!(wait_with(&root, guard.as_raw_fd(), Duration::from_secs(1)).unwrap());
    let contender = root.open(crate::lease::LOCKS[1]).unwrap();
    assert_eq!(
        unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        -1
    );
    drop(guard);
    assert_eq!(
        unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
}

#[test]
fn unknown_holder_is_not_admitted_and_process_death_is_detected() {
    let mut writer = Writer::start("missing", "uninstall");
    let root = writer.fixture.root();
    let guard = root.open(crate::lease::LOCKS[1]).unwrap();
    assert!(!wait_with(&root, guard.as_raw_fd(), Duration::from_secs(1)).unwrap());
    let process = writer.process();
    writer.child.kill().unwrap();
    writer.child.wait().unwrap();
    assert!(process.stable().is_err());
    assert!(wait_with(&root, guard.as_raw_fd(), Duration::from_secs(1)).unwrap());
}

#[test]
fn wrong_descriptor_mode_inode_and_budget_refuse() {
    let writer = Writer::start("normal", "uninstall");
    let root = writer.fixture.root();
    assert!(wait_with(&root, -1, Duration::ZERO).is_err());
    let guard = root.open(crate::lease::LOCKS[1]).unwrap();
    assert!(wait_with(&root, guard.as_raw_fd(), Duration::from_secs(101)).is_err());
    let writable = File::options()
        .write(true)
        .open(writer.fixture.path(crate::lease::LOCKS[1]))
        .unwrap();
    assert!(wait_with(&root, writable.as_raw_fd(), Duration::ZERO).is_err());
    writer.fixture.put(crate::lease::LOCKS[1], b"", 0o600);
    assert!(wait_with(&root, guard.as_raw_fd(), Duration::ZERO).is_err());
}

#[test]
fn installed_monitor_calls_the_native_wait_and_retains_the_original_ofd() {
    let mut writer = Writer::start("normal", "uninstall");
    let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();
    let mut monitor = Command::new("/usr/bin/python3")
        .current_dir(project)
        .args([
            "-B",
            "scripts/tests/test_monitor_native_writer.py",
            "NativeWriterKernel",
        ])
        .env("AEGIS_WRITER_FIXTURE", writer.fixture.path("/"))
        .env("AEGIS_WRITER_LOCK", crate::lease::LOCKS[1])
        .env("AEGIS_HELPER_WORKER", std::env::current_exe().unwrap())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(monitor.stdout.take().unwrap());
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    assert_eq!(line, "writer-seen\n");
    writer.command("release");
    let result = monitor.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn pinned_sealed_native_child_requires_its_live_authenticated_helper_parent() {
    let mut writer = Writer::start("native", "uninstall");
    assert!(find(&writer.fixture.root()).unwrap());
    writer.command("replace-proof");
    assert!(!find(&writer.fixture.root()).unwrap());
    let bad = Writer::start("native-unsealed", "uninstall");
    assert!(!find(&bad.fixture.root()).unwrap());
}
