"""10 Nov apt upgrade 1172 -> 1178: the client keeps its capture across unpack.

dpkg replaces /usr/local/bin/aegis-client while the previous client still holds
aegis-tun0. The monitor assessed during unpack, found that process executing a
replaced (deleted) inode and wrote a sticky foreign-policy drift, because the
restart handoff was armed only by postinst. The package preinst now names that
process before any change, with the same record the guard's restart uses.
"""
import ast
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parents[1]
sys.path.insert(0, str(ROOT / 'scripts/lib'))
sys.path.insert(0, str(TESTS))
import aegis_auto_foreign_policy as policy  # noqa: E402
import test_client_dropin_refresh as dropin  # noqa: E402

BUILDER = ROOT / 'scripts/build-split-deb-packages.sh'
GUARD = ROOT / 'scripts/aegis-device-egress-guard.sh'
HANDOFF_PATH = '/var/lib/aegis-install/client/client-restart-handoff.json'
UPGRADE_PATH = '/var/lib/aegis-install/client/client-upgrade-handoff.json'
BOOT = '11111111-2222-3333-4444-555555555555'
NOW = 5_000_000_000_000
SECOND = 10**9
CLIENT_CGROUP = '0::/system.slice/aegis-client.service\n'
MINUTE = 60 * SECOND
GATEWAY_GROUP = '/aegisgateway.slice/aegis-client.service'
SHOW = ['/usr/bin/systemctl', 'show', 'aegis-client.service', '-p', 'MainPID',
        '-p', 'ControlGroup', '--no-pager']
GUARD_SHOW = ['/usr/bin/systemctl', 'show', 'aegis-client.service', '-p', 'MainPID', '--no-pager']
# apt (240) holds the dpkg frontend lock and runs dpkg (250), which runs the
# preinst (300).
FRONTEND, DPKG, PREINST_PID = 240, 250, 300
PREINST_FUNCTIONS = ('need', 'read_small', 'proc_fields', 'running_client', 'frontend_holder',
                     'handoff_dir_fd', 'publish_row', 'arm_upgrade_handoff',
                     'disarm_upgrade_handoff')
PREINST_CONSTANTS = ('UPGRADE_HANDOFF', 'UPGRADE_WINDOW', 'UPGRADE_HANDOFF_WINDOW_NS',
                     'UPGRADE_WINDOW_CAP_NS', 'FRONTEND_LOCK', 'CLIENT_CONTROL_GROUP',
                     'READ_ENV', 'HANDOFF_ARMED')


def heredoc(function_name, marker):
    text = BUILDER.read_text()
    opening = "<<'%s'\n" % marker
    start = text.index(opening, text.index('\n%s() {' % function_name)) + len(opening)
    return text[start:text.index('\n%s\n' % marker, start)]


def preinst_program():
    return heredoc('write_client_preinst', 'PY')


class RootedOS:
    """The generated preinst's os calls, rooted in a temporary tree.

    Temporary files belong to the test user; report them root-owned so the
    generated ownership policy (not the runner's identity) is exercised.
    """

    def __init__(self, root):
        self.root = str(root)
        self.chowned = []
        # Inodes the kernel would report unlinked, and inodes on another device.
        self.deleted = set()
        self.elsewhere = set()

    def _map(self, path, dir_fd):
        if dir_fd is None and isinstance(path, str) and path.startswith('/'):
            return self.root + path
        return path

    def _rooted(self, value):
        identity = (value.st_dev, value.st_ino)
        return SimpleNamespace(st_mode=value.st_mode, st_uid=0, st_gid=0,
                               st_nlink=0 if identity in self.deleted else value.st_nlink,
                               st_dev=value.st_dev + (identity in self.elsewhere),
                               st_ino=value.st_ino, st_size=value.st_size)

    def open(self, path, flags, mode=0o777, *, dir_fd=None):
        return os.open(self._map(path, dir_fd), flags, mode, dir_fd=dir_fd)

    def stat(self, path, *, dir_fd=None, follow_symlinks=True):
        return self._rooted(os.stat(self._map(path, dir_fd), dir_fd=dir_fd,
                                    follow_symlinks=follow_symlinks))

    def fstat(self, fd):
        return self._rooted(os.fstat(fd))

    def unlink(self, path, *, dir_fd=None):
        os.unlink(self._map(path, dir_fd), dir_fd=dir_fd)

    def fchown(self, fd, uid, gid):
        self.chowned.append((uid, gid))

    def fsync(self, fd):
        # macOS refuses fsync on some directory descriptors; the call order,
        # not the runner's filesystem, is what this harness exercises.
        try:
            os.fsync(fd)
        except OSError:
            pass

    def geteuid(self):
        return 0

    def getpid(self):
        return PREINST_PID

    def __getattr__(self, name):
        return getattr(os, name)


def generated_handoff(root, main_pid=200, clock=None, group='/system.slice/aegis-client.service',
                      rooted=None):
    """The actual generated preinst handoff functions over a rooted system."""
    tree = ast.parse(preinst_program())
    wanted = set(PREINST_FUNCTIONS) | set(PREINST_CONSTANTS)
    selected = [node for node in tree.body
                if isinstance(node, ast.FunctionDef) and node.name in PREINST_FUNCTIONS or
                isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and
                                                     target.id in PREINST_CONSTANTS
                                                     for target in node.targets)]
    found = {node.name if isinstance(node, ast.FunctionDef) else node.targets[0].id
             for node in selected}
    if found != wanted:
        raise AssertionError('generated preinst has no upgrade handoff: missing %s' %
                             sorted(wanted - found))
    calls = []

    def run(argv, **kwargs):
        calls.append(list(argv))
        if list(argv) != SHOW:
            raise AssertionError(argv)
        group_line = group if main_pid else ''
        return subprocess.CompletedProcess(
            argv, 0, ('ControlGroup=%s\nMainPID=%d\n' % (group_line, main_pid)).encode(), b'')

    rooted = rooted if rooted is not None else RootedOS(root)
    clock = clock if clock is not None else [NOW]
    namespace = {'os': rooted, 'stat': stat, 're': re, 'json': json, 'secrets': secrets,
                 'hashlib': hashlib,
                 'sys': SimpleNamespace(platform='linux', argv=['preinst', 'upgrade', '0.3.50-1172'],
                                        stderr=io.StringIO()),
                 'subprocess': SimpleNamespace(run=run),
                 'time': SimpleNamespace(monotonic_ns=lambda: clock[0])}
    exec(compile(ast.Module(body=selected, type_ignores=[]), '<generated client preinst>', 'exec'),
         namespace)
    namespace['_calls'] = calls
    namespace['_os'] = rooted
    return namespace


class FakeHost:
    """A host whose previous client (pid 200) holds aegis-tun0."""

    def __init__(self, root):
        self.root = root
        (root / 'run/systemd/system').mkdir(parents=True)
        (root / 'proc/1').mkdir(parents=True)
        (root / 'proc/1/root').symlink_to(root, target_is_directory=True)
        random = root / 'proc/sys/kernel/random'
        random.mkdir(parents=True)
        self.boot = random / 'boot_id'
        self.boot.write_text(BOOT + '\n')
        (root / 'proc/self/ns').mkdir(parents=True)
        self.namespace = root / 'proc/self/ns/net'
        self.namespace.write_bytes(b'synthetic netns')
        self.zero = root / 'sysctl-zero'
        self.zero.write_text('0\n')
        self.client_dir = root / 'var/lib/aegis-install/client'
        self.client_dir.mkdir(parents=True)
        for path in (root / 'var', root / 'var/lib', root / 'var/lib/aegis-install', self.client_dir):
            path.chmod(0o755)
        (root / 'usr/local/bin').mkdir(parents=True)
        self.binary = root / 'usr/local/bin/aegis-client'
        self.binary.write_bytes(b'previous release client')
        self.binary.chmod(0o755)
        self.deleted = None
        self.process(200, self.binary, starttime=42)
        dpkg = root / 'var/lib/dpkg'
        dpkg.mkdir(parents=True)
        self.lock = dpkg / 'lock-frontend'
        self.lock.write_bytes(b'')
        for pid, parent, starttime in ((FRONTEND, 1, 30), (DPKG, FRONTEND, 31),
                                       (PREINST_PID, DPKG, 32)):
            self.bare(pid, parent, starttime)
        self.locks(FRONTEND)

    def bare(self, pid, parent, starttime):
        process = self.root / 'proc' / str(pid)
        process.mkdir(exist_ok=True)
        (process / 'stat').write_text('%d (frontend) S %d ' % (pid, parent) +
                                      ' '.join(['0'] * 17 + [str(starttime)]))

    def locks(self, *holders, kind='WRITE'):
        ino = self.lock.stat().st_ino
        rows = ['%d: POSIX  ADVISORY  %s %d 08:01:%d 0 EOF' % (index + 1, kind, pid, ino)
                for index, pid in enumerate(holders)]
        rows.append('9: FLOCK  ADVISORY  WRITE 777 08:01:12 0 EOF')
        (self.root / 'proc/locks').write_text('\n'.join(rows) + '\n')

    @property
    def upgrade(self):
        return self.client_dir / 'client-upgrade-handoff.json'

    @property
    def handoff(self):
        return self.client_dir / 'client-restart-handoff.json'

    def process(self, pid, executable, *, starttime, cgroup=CLIENT_CGROUP, tun=True):
        process = self.root / 'proc' / str(pid)
        for name in ('fd', 'fdinfo', 'ns'):
            (process / name).mkdir(parents=True)
        (process / 'cgroup').write_text(cgroup)
        (process / 'stat').write_text('%d (aegis-client) ' % pid +
                                      ' '.join(['S'] + ['0'] * 18 + [str(starttime)]))
        (process / 'exe').symlink_to(executable)
        (process / 'ns/net').symlink_to(self.namespace)
        if tun:
            (process / 'fd/9').symlink_to('/dev/net/tun')
            (process / 'fdinfo/9').write_text('iff:\taegis-tun0\n')
        return process

    def exit(self, pid):
        process = self.root / 'proc' / str(pid)
        for path in sorted(process.rglob('*'), key=lambda item: -len(item.parts)):
            path.rmdir() if path.is_dir() and not path.is_symlink() else path.unlink()
        process.rmdir()

    def replace_binary(self):
        """dpkg unpack: the incoming file takes the path, pid 200 keeps the old inode."""
        kept = self.root / 'replaced-inode'
        os.rename(self.binary, kept)
        self.binary.write_bytes(b'incoming release client')
        self.binary.chmod(0o755)
        exe = self.root / 'proc/200/exe'
        exe.unlink()
        exe.symlink_to(kept)
        info = kept.stat()
        self.deleted = (info.st_dev, info.st_ino)

    def paths(self, value):
        fixed = {'/usr/local/bin/aegis-client': self.binary, '/proc': self.root / 'proc',
                 '/var/lib/dpkg/lock-frontend': self.lock,
                 '/proc/sys/net/ipv4/ip_forward': self.zero,
                 '/proc/sys/net/ipv6/conf/all/forwarding': self.zero}
        if value in fixed:
            return fixed[value]
        if isinstance(value, str) and value.startswith('/proc/'):
            return Path(str(self.root) + value)
        return Path(value)

    @contextlib.contextmanager
    def reader(self, *, record=False, now=NOW + 5 * SECOND):
        """The monitor's reader over this host: /proc/<pid>/exe of a replaced
        binary resolves to its old inode with no remaining link ("(deleted)")."""
        real_stat = os.stat
        installed = self.binary.stat()

        def metadata(path, *args, **kwargs):
            # Root-owned as on the host; the deleted inode has no link left.
            value = real_stat(path, *args, **kwargs)
            identity = (value.st_dev, value.st_ino)
            nlink = (0 if identity == self.deleted else
                     1 if identity == (installed.st_dev, installed.st_ino) else value.st_nlink)
            return SimpleNamespace(
                st_mode=value.st_mode, st_uid=0, st_gid=0, st_dev=value.st_dev,
                st_ino=value.st_ino, st_size=value.st_size, st_mtime_ns=value.st_mtime_ns,
                st_ctime_ns=value.st_ctime_ns, st_nlink=nlink)

        def linkless(path, *args, **kwargs):
            """Path.lstat() reaches os.stat up to Python 3.12 and os.lstat after it."""
            return metadata(path, *args, follow_symlinks=False, **kwargs)

        def trusted(path, limit=None):
            name = str(path)
            if name == str(policy.RESTART_HANDOFF):
                return self.handoff.read_bytes()
            if name == UPGRADE_PATH:
                return self.upgrade.read_bytes()
            if record and name == '/var/lib/aegis-install/client/auto-guardian-install.json':
                return json.dumps({'schema': 'aegis_auto_guardian_install_v1', 'worker_sha256':
                                   hashlib.sha256(self.binary.read_bytes()).hexdigest()}).encode()
            raise FileNotFoundError(name)

        with mock.patch.object(policy, 'Path', side_effect=self.paths), \
             mock.patch.object(policy.os, 'stat', side_effect=metadata), \
             mock.patch.object(policy.os, 'lstat', side_effect=linkless), \
             mock.patch.object(policy, 'trusted_read', side_effect=trusted), \
             mock.patch.object(policy.socket, 'if_nametoindex', return_value=9), \
             mock.patch.object(policy.time, 'monotonic_ns', return_value=now):
            yield

    def admitted(self, **reader):
        """capture_tun_owner as the monitor calls it; a raise is a refusal too."""
        with self.reader(**reader):
            try:
                return policy.capture_tun_owner({'ifindex': 9})
            except policy.ForeignPolicyRefused:
                return False


LINKS = [{'ifname': 'lo', 'ifindex': 1}, {'ifname': 'up0', 'ifindex': 2},
         {'ifname': 'aegis-tun0', 'ifindex': 9,
          'linkinfo': {'info_kind': 'tun', 'info_data': {'type': 'tun', 'persist': False}}}]
FOREIGN_REDIRECT = [
    {'table': {'family': 'inet', 'name': 'foreign_upgrade_window', 'handle': 1}},
    {'chain': {'family': 'inet', 'table': 'foreign_upgrade_window', 'name': 'out',
               'handle': 1, 'type': 'nat', 'hook': 'output', 'prio': -100, 'policy': 'accept'}},
    {'rule': {'family': 'inet', 'table': 'foreign_upgrade_window', 'chain': 'out', 'handle': 2,
              'expr': [{'redirect': {'port': 7}}]}}]


class UpgradeWindow(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.host = FakeHost(self.root)

    def arm(self, **kwargs):
        preinst = generated_handoff(self.root, **kwargs)
        preinst['arm_upgrade_handoff']()
        return preinst

    def command(self, ruleset):
        def run(*args):
            if args == policy.IPTABLES_VERSION:
                return b'iptables v1.8.10 (nf_tables)'
            if args == policy.LINK_INVENTORY:
                return json.dumps(LINKS).encode()
            if args[0] == 'tc':
                return b'[]'
            if args == policy.RULESET:
                return json.dumps({'nftables': ruleset}).encode()
            return b''
        return run

    def check_links(self):
        with self.host.reader(), \
             mock.patch.object(policy, 'run', side_effect=self.command([])), \
             mock.patch.object(policy, 'prefetch', return_value=contextlib.nullcontext()), \
             mock.patch.object(policy, 'bpf_bindings'):
            return policy.check_links('up0')

    def assess(self, ruleset):
        with self.host.reader(), \
             mock.patch.object(policy, 'run', side_effect=self.command(ruleset)), \
             mock.patch.object(policy, 'prefetch', side_effect=lambda *argv: contextlib.nullcontext()), \
             mock.patch.object(policy, 'bpf_bindings'), \
             mock.patch.object(policy.os, 'geteuid', return_value=0), \
             mock.patch.object(policy.shutil, 'which', return_value=None), \
             mock.patch.object(policy, 'ufw_integrity', return_value={
                 'class': 'absent', 'sha256': 'a' * 64, 'enabled': False}):
            return policy.assess_foreign_policy('up0', state_path=self.root / 'no-guard-state')

    # The VM defect, reproduced at the monitor's own refusal.
    def test_replaced_binary_without_handoff_is_refused(self):
        self.host.replace_binary()
        self.assertFalse(self.host.admitted())
        self.assertFalse(self.host.admitted(record=True))
        with self.assertRaisesRegex(policy.ForeignPolicyRefused, 'capture interface owner'):
            self.check_links()

    def test_preinst_names_the_running_client_before_any_change(self):
        before = self.host.binary.stat()
        preinst = self.arm()
        self.assertEqual(preinst['_calls'], [SHOW])
        info = self.host.handoff.lstat()
        self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
        self.assertEqual(info.st_nlink, 1)
        self.assertEqual(preinst['_os'].chowned, [(0, 0), (0, 0)])
        raw = self.host.handoff.read_bytes()
        row = json.loads(raw)
        self.assertEqual(raw, (json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n').encode())
        self.assertEqual(set(row), policy.RESTART_HANDOFF_KEYS)
        self.assertEqual(row, {
            'schema': 'aegis_client_restart_handoff_v1', 'boot_id': BOOT,
            'unit': 'aegis-client.service', 'previous_pid': 200, 'previous_starttime': 42,
            'previous_dev': before.st_dev, 'previous_ino': before.st_ino,
            'created_monotonic_ns': NOW,
            # The previous release's monitor still runs during unpack and its
            # loaded reader admits no longer span.
            'deadline_monotonic_ns': NOW + policy.RESTART_HANDOFF_WINDOW_NS})
        self.assertEqual(preinst['UPGRADE_HANDOFF'], HANDOFF_PATH)
        self.assertEqual(str(policy.RESTART_HANDOFF), HANDOFF_PATH)
        window = json.loads(self.host.upgrade.read_bytes())
        self.assertEqual(stat.S_IMODE(self.host.upgrade.lstat().st_mode), 0o600)
        self.assertEqual(window, dict(
            {key: row[key] for key in row if key not in ('schema', 'deadline_monotonic_ns')},
            schema='aegis_client_upgrade_handoff_v1',
            previous_cgroup='/system.slice/aegis-client.service',
            frontend_pid=FRONTEND, frontend_starttime=30,
            frontend_lock_ino=self.host.lock.stat().st_ino,
            deadline_monotonic_ns=NOW + 30 * MINUTE))
        self.assertEqual(set(window), policy.UPGRADE_HANDOFF_KEYS)
        self.assertEqual(preinst['UPGRADE_WINDOW'], UPGRADE_PATH)
        self.assertEqual(str(policy.UPGRADE_HANDOFF), UPGRADE_PATH)
        # Nothing else changed: no temporary left, the 0755 directory untouched.
        self.assertEqual(sorted(path.name for path in self.host.client_dir.iterdir()),
                         ['client-restart-handoff.json', 'client-upgrade-handoff.json'])
        self.assertEqual(stat.S_IMODE(self.host.client_dir.stat().st_mode), 0o755)

    def test_preinst_handoff_admits_the_replaced_client(self):
        self.arm()
        self.host.replace_binary()
        self.assertTrue(self.host.admitted())
        # An AUTO guardian receipt pins a digest; the deleted inode reaches the
        # handoff instead of an executable-trust refusal.
        self.assertTrue(self.host.admitted(record=True))
        self.assertEqual(self.check_links(), ['lo', 'up0', 'aegis-tun0'])
        # The postinst restart: the successor on the installed binary.
        self.host.exit(200)
        self.host.process(201, self.host.binary, starttime=77)
        self.assertTrue(self.host.admitted())

    def test_handoff_never_admits_another_holder(self):
        self.arm()
        self.host.replace_binary()
        intruder = self.root / 'intruder'
        intruder.write_bytes(b'foreign')
        intruder.chmod(0o755)
        for cgroup in (CLIENT_CGROUP, '0::/user.slice/user-1000.slice/session-2.scope\n'):
            with self.subTest('second holder', cgroup=cgroup):
                self.host.process(201, intruder, starttime=43, cgroup=cgroup)
                self.assertFalse(self.host.admitted())
                self.assertFalse(self.host.admitted(record=True))
                self.host.exit(201)
        with self.subTest('only a different pid holds the TUN'):
            self.host.exit(200)
            self.host.process(201, intruder, starttime=43)
            self.assertFalse(self.host.admitted())
            self.host.exit(201)
        with self.subTest('recorded pid reused by another process'):
            self.host.process(200, self.root / 'replaced-inode', starttime=99)
            self.assertFalse(self.host.admitted())
            self.assertFalse(self.host.admitted(record=True))

    def test_expired_early_or_other_boot_handoff_refuses(self):
        self.arm()
        self.host.replace_binary()
        # The 90 s restart record alone: the frontend run has ended.
        self.host.locks()
        self.assertTrue(self.host.admitted(now=NOW + policy.RESTART_HANDOFF_WINDOW_NS))
        self.assertFalse(self.host.admitted(now=NOW + policy.RESTART_HANDOFF_WINDOW_NS + 1))
        self.assertFalse(self.host.admitted(now=NOW - 1))
        self.host.boot.write_text('99999999-2222-3333-4444-555555555555\n')
        self.assertFalse(self.host.admitted())

    def test_foreign_rule_inside_the_window_still_refuses(self):
        self.arm()
        self.host.replace_binary()
        self.assertEqual(self.assess([])['class'], 'filter_only')
        with self.assertRaises(policy.ForeignPolicyRefused):
            self.assess(FOREIGN_REDIRECT)

    def test_no_running_client_or_no_live_systemd_arms_nothing(self):
        self.arm(main_pid=0)
        self.assertFalse(self.host.handoff.exists())
        (self.root / 'proc/1/root').unlink()
        (self.root / 'proc/1/root').symlink_to(self.root / 'proc', target_is_directory=True)
        preinst = self.arm()
        self.assertEqual(preinst['_calls'], [])
        self.assertFalse(self.host.handoff.exists())
        (self.root / 'proc/1/root').unlink()
        (self.root / 'proc/1/root').symlink_to(self.root, target_is_directory=True)
        (self.root / 'run/systemd/system').rmdir()
        self.arm()
        self.assertFalse(self.host.handoff.exists())

    def test_preinst_refuses_a_client_that_is_not_the_installed_binary(self):
        other = self.root / 'other'
        other.write_bytes(b'not the installed client')
        exe = self.root / 'proc/200/exe'
        for case in ('executable', 'cgroup'):
            with self.subTest(case):
                if case == 'executable':
                    exe.unlink()
                    exe.symlink_to(other)
                else:
                    exe.unlink()
                    exe.symlink_to(self.host.binary)
                    (self.root / 'proc/200/cgroup').write_text('0::/user.slice/foreign.scope\n')
                with self.assertRaises(ValueError):
                    self.arm()
                self.assertEqual(list(self.host.client_dir.iterdir()), [])

    def test_refused_preinst_ends_the_window_it_armed(self):
        preinst = self.arm()
        self.assertTrue(self.host.handoff.exists())
        self.assertTrue(self.host.upgrade.exists())
        preinst['disarm_upgrade_handoff']()
        self.assertFalse(self.host.handoff.exists())
        self.assertFalse(self.host.upgrade.exists())
        # A run that armed nothing never removes another writer's record.
        self.host.handoff.write_text('{}\n')
        generated_handoff(self.root)['disarm_upgrade_handoff']()
        self.assertTrue(self.host.handoff.exists())


    # Round 2: the window follows the package run, not a fixed span.
    def test_window_lasts_the_frontend_run_and_ends_with_it(self):
        self.arm()
        self.host.replace_binary()
        # apt unpacked everything, ran triggers, and configures 20 minutes later.
        self.assertTrue(self.host.admitted(now=NOW + 20 * MINUTE))
        self.assertTrue(self.host.admitted(now=NOW + 20 * MINUTE, record=True))
        # apt finished or died: the lock is released, the window is over.
        self.host.locks()
        self.assertFalse(self.host.admitted(now=NOW + 2 * MINUTE))

    def test_frontend_window_refuses_cap_boot_reuse_and_other_lock_holders(self):
        self.arm()
        self.host.replace_binary()
        self.assertTrue(self.host.admitted(now=NOW + 5 * MINUTE))
        self.assertFalse(self.host.admitted(now=NOW + 30 * MINUTE + 1))
        self.host.boot.write_text('99999999-2222-3333-4444-555555555555\n')
        self.assertFalse(self.host.admitted(now=NOW + 5 * MINUTE))
        self.host.boot.write_text(BOOT + '\n')
        # lock_replaced last: the recorded lock inode cannot come back.
        for case in ('other_holder', 'read_lock', 'pid_reused', 'unbounded', 'lock_replaced'):
            with self.subTest(case):
                original = self.host.upgrade.read_bytes()
                if case == 'other_holder':
                    self.host.bare(241, 1, 30)
                    self.host.locks(241)
                elif case == 'read_lock':
                    self.host.locks(FRONTEND, kind='READ')
                elif case == 'pid_reused':
                    self.host.bare(FRONTEND, 1, 31)
                elif case == 'lock_replaced':
                    # Create the replacement while the recorded file still
                    # exists: on a live host the holder's open descriptor
                    # keeps that inode allocated. unlink-then-create lets
                    # ext4 hand the freed number straight back.
                    recorded = self.host.lock.stat().st_ino
                    replacement = self.host.lock.with_name('lock-frontend.new')
                    replacement.write_bytes(b'')
                    os.replace(replacement, self.host.lock)
                    self.assertNotEqual(self.host.lock.stat().st_ino, recorded)
                    self.host.locks(FRONTEND)
                else:
                    row = json.loads(original)
                    row['deadline_monotonic_ns'] = row['created_monotonic_ns'] + 30 * MINUTE + 1
                    self.host.upgrade.write_text(json.dumps(row) + '\n')
                self.assertFalse(self.host.admitted(now=NOW + 5 * MINUTE))
                self.host.bare(FRONTEND, 1, 30)
                self.host.locks(FRONTEND)
                self.host.upgrade.write_bytes(original)
                if case != 'lock_replaced':
                    self.assertTrue(self.host.admitted(now=NOW + 5 * MINUTE))

    def test_without_an_ancestor_lock_holder_only_the_90s_record_is_armed(self):
        for holders in ((), (241,)):
            with self.subTest(holders=holders):
                self.host.bare(241, 1, 30)
                self.host.locks(*holders)
                self.arm()
                self.assertTrue(self.host.handoff.exists())
                self.assertFalse(self.host.upgrade.exists())
                self.host.handoff.unlink()

    def test_stuck_client_on_the_deleted_inode_can_still_upgrade(self):
        # An earlier failed upgrade replaced the binary; the unit still runs
        # the unlinked old inode. A retry names exactly that inode.
        self.host.replace_binary()
        rooted = RootedOS(self.root)
        rooted.deleted.add(self.host.deleted)
        preinst = generated_handoff(self.root, rooted=rooted)
        preinst['arm_upgrade_handoff']()
        for path in (self.host.handoff, self.host.upgrade):
            row = json.loads(path.read_bytes())
            self.assertEqual((row['previous_dev'], row['previous_ino']), self.host.deleted)
        self.assertTrue(self.host.admitted(now=NOW + 10 * MINUTE))
        self.host.handoff.unlink()
        self.host.upgrade.unlink()
        # The same unlinked inode on another filesystem is not that client.
        rooted.elsewhere.add(self.host.deleted)
        preinst = generated_handoff(self.root, rooted=rooted)
        with self.assertRaises(ValueError):
            preinst['arm_upgrade_handoff']()
        self.assertIn('systemctl stop aegis-client.service', preinst['sys'].stderr.getvalue())
        self.assertEqual(list(self.host.client_dir.iterdir()), [])

    def test_gateway_slice_client_is_named_by_its_control_group(self):
        gateway = '0::' + GATEWAY_GROUP + '\n'
        (self.root / 'proc/200/cgroup').write_text(gateway)
        # PID1's ControlGroup and the process's own cgroup must agree.
        with self.assertRaises(ValueError):
            self.arm(group='/system.slice/aegis-client.service')
        self.assertEqual(list(self.host.client_dir.iterdir()), [])
        self.arm(group=GATEWAY_GROUP)
        self.assertEqual(json.loads(self.host.upgrade.read_bytes())['previous_cgroup'],
                         GATEWAY_GROUP)
        self.host.replace_binary()
        self.assertTrue(self.host.admitted())
        self.host.exit(200)
        self.host.process(201, self.host.binary, starttime=77, cgroup=gateway)
        self.assertTrue(self.host.admitted())
        intruder = self.root / 'intruder'
        intruder.write_bytes(b'foreign')
        self.host.process(202, intruder, starttime=78, cgroup=gateway)
        self.assertFalse(self.host.admitted())


class PackageHookContract(unittest.TestCase):
    def test_preinst_arms_before_main_and_clears_on_refusal(self):
        tree = ast.parse(preinst_program())
        tail = [node for node in tree.body if isinstance(node, ast.Try)]
        self.assertEqual(len(tail), 1)
        body = ast.unparse(ast.Module(body=tail[0].body, type_ignores=[]))
        self.assertIn("if ACTION == 'upgrade':", body)
        # The handoff is the first effect: main() owns every other write,
        # including cold_dir_fd's 0700 tightening of the client directory.
        self.assertLess(body.index('arm_upgrade_handoff()'), body.index('main()'))
        handler = ast.unparse(ast.Module(body=tail[0].handlers[0].body, type_ignores=[]))
        self.assertLess(handler.index('disarm_upgrade_handoff()'), handler.index('sys.exit(1)'))
        action = next(node for node in tree.body if isinstance(node, ast.Assign) and
                      any(isinstance(t, ast.Name) and t.id == 'ACTION' for t in node.targets))
        self.assertEqual(ast.unparse(action.value), "sys.argv[1] if len(sys.argv) > 1 else ''")
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        reached, pending = set(), ['arm_upgrade_handoff']
        while pending:
            name = pending.pop()
            if name in reached:
                continue
            reached.add(name)
            for node in ast.walk(functions[name]):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and \
                        node.func.id in functions:
                    pending.append(node.func.id)
        self.assertNotIn('cold_dir_fd', reached)
        self.assertNotIn('main', reached)
        source = '\n'.join(ast.unparse(functions[name]) for name in reached)
        self.assertNotIn('chmod(', source.replace('os.fchmod(fd, 384)', ''))
        self.assertNotIn('mkdir', source)

    def test_postinst_clears_the_window_on_every_exit(self):
        text = BUILDER.read_text()
        postinst = text[text.index('\nwrite_postinst() {'):text.index('\nwrite_prerm() {')]
        trap = "trap 'rm -f -- %s %s' EXIT" % (HANDOFF_PATH, UPGRADE_PATH)
        self.assertEqual(postinst.count(trap), 1)
        client = postinst.index('  else\n    cat >> "${path}" <<\'EOF\'\n', postinst.index('aegis-server'))
        self.assertLess(client, postinst.index(trap))
        self.assertLess(postinst.index(trap), postinst.index('refresh-client-dropin'))
        with tempfile.TemporaryDirectory() as temporary:
            record = Path(temporary) / 'client-restart-handoff.json'
            window = Path(temporary) / 'client-upgrade-handoff.json'
            for status in (0, 1, 7):
                with self.subTest(status=status):
                    record.write_text('{}\n')
                    window.write_text('{}\n')
                    local = trap.replace(HANDOFF_PATH, str(record)).replace(UPGRADE_PATH, str(window))
                    script = 'set -e\n%s\n%s\n' % (local, 'exit %d' % status if status != 1 else 'false')
                    result = subprocess.run(['/bin/sh', '-c', script], timeout=10)
                    self.assertEqual(result.returncode, status)
                    self.assertFalse(record.exists())
                    self.assertFalse(window.exists())

    def removal_hook(self, hook, record):
        program = heredoc('write_client_removal_hook', 'PY_REMOVAL').replace(
            'AEGIS_REMOVAL_HOOK', hook)
        tree = ast.parse(program)
        selected = [node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name in (
                        'need', 'clear_upgrade_handoff', 'main') or
                    isinstance(node, ast.Assign) and any(
                        isinstance(t, ast.Name) and t.id in ('HOOK', 'UPGRADE_HANDOFFS')
                        for t in node.targets)]
        namespace = {'Path': Path, 'os': os, 'sys': SimpleNamespace(argv=[], platform='darwin')}
        exec(compile(ast.Module(body=selected, type_ignores=[]), '<generated removal hook>', 'exec'),
             namespace)
        self.assertEqual([str(path) for path in namespace['UPGRADE_HANDOFFS']],
                         [HANDOFF_PATH, UPGRADE_PATH])
        namespace['UPGRADE_HANDOFFS'] = (record, record.with_name('client-upgrade-handoff.json'))
        return namespace

    def test_postrm_abort_upgrade_clears_and_continuing_paths_keep_the_window(self):
        with tempfile.TemporaryDirectory() as temporary:
            record = Path(temporary) / 'client-restart-handoff.json'
            for hook, action, kept in (('postrm', 'abort-upgrade', False),
                                       # dpkg continues to configure after a
                                       # successful failed-upgrade; postinst ends it.
                                       ('postrm', 'failed-upgrade', True),
                                       ('postrm', 'upgrade', True),
                                       ('prerm', 'upgrade', True),
                                       ('prerm', 'failed-upgrade', True)):
                with self.subTest(hook=hook, action=action):
                    record.write_text('{}\n')
                    record.with_name('client-upgrade-handoff.json').write_text('{}\n')
                    namespace = self.removal_hook(hook, record)
                    namespace['sys'].argv = [hook, action, '0.3.50-1172']
                    namespace['main']()
                    self.assertEqual(record.exists(), kept)
                    self.assertEqual(record.with_name('client-upgrade-handoff.json').exists(), kept)
            namespace = self.removal_hook('postrm', record)
            namespace['sys'].argv = ['postrm', 'abort-upgrade', '0.3.50-1172']
            namespace['main']()
            self.assertFalse(record.exists())


class GuardRestartsReplacedClient(unittest.TestCase):
    """postinst's refresh: a current drop-in no longer skips the restart when
    the package replaced the binary the running client executes."""

    def run_main(self, dropin_text, replaced):
        guard = dropin.load_refresh()
        events = []
        state = tempfile.NamedTemporaryFile('w', delete=False)
        state.write('armed=1\n')
        state.close()
        self.addCleanup(Path(state.name).unlink)

        def run(argv, **kwargs):
            argv = list(argv)
            if argv[:3] == ['/usr/bin/systemctl', 'show', 'aegis-client.service']:
                return subprocess.CompletedProcess(argv, 0,
                    b'TimeoutStopUSec=1min 30s\nTimeoutStartUSec=3min\n', b'')
            if argv == ['/usr/bin/systemctl', 'restart', 'aegis-foreign-policy-monitor.service']:
                events.append('monitor_restart')
                return subprocess.CompletedProcess(argv, 0)
            if argv[:2] == ['/usr/bin/systemctl', 'is-active'] and \
                    argv[-1] == 'aegis-foreign-policy-monitor.service':
                return subprocess.CompletedProcess(argv, 0, b'active\n', b'')
            if argv[:3] == ['/usr/bin/systemctl', 'show', 'aegis-foreign-policy-monitor.service']:
                return subprocess.CompletedProcess(argv, 0, b'MainPID=4242\n', b'')
            if 'aegis-client.service' in argv and 'restart' in argv:
                events.append('client_restart')
                return subprocess.CompletedProcess(argv, 0)
            if argv == ['/usr/bin/systemctl', 'daemon-reload']:
                events.append('daemon_reload')
                return subprocess.CompletedProcess(argv, 0)
            if argv[:2] == ['/usr/bin/systemctl', 'is-active']:
                return subprocess.CompletedProcess(argv, 0)
            raise AssertionError(argv)

        clock = [0.0]
        guard.update(
            STATE=state.name,
            subprocess=SimpleNamespace(run=run, DEVNULL=subprocess.DEVNULL,
                                       SubprocessError=subprocess.SubprocessError,
                                       CalledProcessError=subprocess.CalledProcessError,
                                       TimeoutExpired=subprocess.TimeoutExpired),
            time=SimpleNamespace(monotonic=lambda: clock[0],
                                 sleep=lambda seconds: clock.__setitem__(0, clock[0] + seconds),
                                 monotonic_ns=lambda: 0),
            read_regular=lambda path, limit: (b'armed=1\n' if path == state.name else b'current\n'),
            refresh_client_dropin_text=lambda text: dropin_text,
            publish=lambda text: events.append('publish_dropin'),
            client_binary_replaced=lambda: events.append('binary_check') or replaced,
            publish_restart_handoff=lambda: events.append('handoff'),
            publish_monitor_restart_nonce=lambda: events.append('nonce'),
            clear_monitor_restart_nonce=lambda: events.append('clear_nonce'),
            clear_restart_handoff=lambda: events.append('clear_handoff'))
        real_isdir = guard['os'].path.isdir
        with mock.patch.object(guard['os'].path, 'isdir',
                               side_effect=lambda path: path == '/run/systemd/system' or real_isdir(path)):
            guard['main']()
        return events

    def test_current_dropin_with_replaced_binary_restarts_under_the_handoff(self):
        self.assertEqual(self.run_main(None, True),
                         ['binary_check', 'handoff', 'nonce', 'monitor_restart', 'client_restart',
                          'clear_nonce', 'clear_handoff'])

    def test_current_dropin_and_installed_binary_is_left_alone(self):
        self.assertEqual(self.run_main(None, False), ['binary_check'])

    def test_changed_dropin_keeps_its_restart(self):
        self.assertEqual(self.run_main('new\n', False),
                         ['publish_dropin', 'daemon_reload', 'handoff', 'nonce', 'monitor_restart',
                          'client_restart', 'clear_nonce', 'clear_handoff'])

    def test_binary_check_compares_the_running_inode_with_the_installed_file(self):
        guard = dropin.load_refresh()
        shown = {'pid': 200}
        identities = {'/proc/200/exe': (5, 10), '/usr/local/bin/aegis-client': (5, 10)}

        def run(argv, **kwargs):
            self.assertEqual(list(argv), GUARD_SHOW)
            return subprocess.CompletedProcess(argv, 0, b'MainPID=%d\n' % shown['pid'], b'')

        def fake_stat(path, follow_symlinks=True):
            if path not in identities:
                raise FileNotFoundError(path)
            self.assertEqual(follow_symlinks, path.startswith('/proc/'))
            dev, ino = identities[path]
            return SimpleNamespace(st_dev=dev, st_ino=ino)

        guard.update(subprocess=SimpleNamespace(run=run),
                     os=SimpleNamespace(stat=fake_stat))
        self.assertFalse(guard['client_binary_replaced']())
        identities['/usr/local/bin/aegis-client'] = (5, 11)
        self.assertTrue(guard['client_binary_replaced']())
        shown['pid'] = 0
        self.assertFalse(guard['client_binary_replaced']())
        shown['pid'] = 201
        self.assertFalse(guard['client_binary_replaced']())


if __name__ == '__main__':
    unittest.main()
