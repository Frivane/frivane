"""Package update on guests (25 Nov, Ubuntu 24.04 and 26.04, full-wide).

Two refusals besides the backup link of the client: the monitor read its own
packaged UFW pin list while dpkg held the replaced file under a second name, and
an update started while the client was starting or waiting for its automatic
restart had no window, because only a running client can be named. Each left a
sticky foreign-policy drift with the client down.
"""
import ast
import contextlib
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / 'scripts/build-split-deb-packages.sh'
FRAGMENT = ROOT / 'packaging/debian/client-preinst-settle.sh'
spec = importlib.util.spec_from_file_location(
    'unpack_foreign_policy', ROOT / 'scripts/lib/aegis_auto_foreign_policy.py')
policy = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = policy
spec.loader.exec_module(policy)
FIELDS = ('st_mode', 'st_uid', 'st_gid', 'st_dev', 'st_ino', 'st_size', 'st_mtime_ns',
          'st_ctime_ns', 'st_nlink')


class PackagedFile(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.pins = self.root / policy.UFW_PIN_FILE
        self.pins.write_bytes(b'previous')
        self.pins.chmod(0o644)
        self.backup = self.pins.with_name(self.pins.name + '.dpkg-tmp')
        self.backup_uid = 0
        self.during_read = lambda: None

    def rename(self):
        incoming = self.pins.with_name(self.pins.name + '.dpkg-new')
        incoming.write_bytes(b'incoming')
        incoming.chmod(0o644)
        os.rename(incoming, self.pins)

    @contextlib.contextmanager
    def rooted(self):
        real_lstat, real_fstat, seen = Path.lstat, os.fstat, []

        def row(value, uid=0):
            mode = value.st_mode if stat.S_ISREG(value.st_mode) else value.st_mode & ~0o022
            return SimpleNamespace(**dict({name: getattr(value, name) for name in FIELDS},
                                          st_uid=uid, st_mode=mode))

        def lstat(path):
            return row(real_lstat(path), self.backup_uid if path == self.backup else 0)

        def fstat(descriptor):
            if seen:
                self.during_read()
            seen.append(descriptor)
            return row(real_fstat(descriptor))

        with mock.patch.object(Path, 'lstat', lstat), \
             mock.patch.object(policy.os, 'fstat', side_effect=fstat):
            yield

    def read(self, **options):
        with self.rooted():
            try:
                return policy.trusted_read(self.pins, **options)
            except policy.ForeignPolicyRefused as error:
                return str(error)

    def test_every_step_of_the_unpack_is_read(self):
        self.assertEqual(self.read(package=True), b'previous')
        os.link(self.pins, self.backup)
        self.assertEqual(self.read(package=True), b'previous')
        self.rename()
        self.assertEqual(self.read(package=True), b'incoming')
        self.backup.unlink()
        self.assertEqual(self.read(package=True), b'incoming')

    def test_a_step_during_the_read_is_not_a_change_of_the_content(self):
        self.during_read = lambda: os.link(self.pins, self.backup)
        self.assertEqual(self.read(package=True), b'previous')
        self.during_read = self.rename
        self.assertEqual(self.read(package=True), b'previous')

    def test_another_second_name_is_refused(self):
        other = self.root / 'other-name'
        os.link(self.pins, other)
        self.assertEqual(self.read(package=True), 'untrusted policy file')
        os.link(self.pins, self.backup)
        self.assertEqual(self.read(package=True), 'untrusted policy file')
        other.unlink()
        self.backup_uid = 1000
        self.assertEqual(self.read(package=True), 'untrusted policy file')
        self.backup_uid = 0
        self.assertEqual(self.read(package=True), b'previous')
        other.write_bytes(b'x')
        self.backup.unlink()
        os.link(self.pins, self.root / 'third')
        self.backup.write_bytes(b'another inode')
        self.assertEqual(self.read(package=True), 'untrusted policy file')

    def test_a_written_file_is_still_a_race(self):
        self.during_read = lambda: self.pins.write_bytes(b'changed length')
        self.assertEqual(self.read(package=True), 'policy file raced')
        self.pins.write_bytes(b'previous')
        self.during_read = lambda: os.utime(self.pins, ns=(1, 1))
        self.assertEqual(self.read(package=True), 'policy file raced')

    def test_every_other_policy_file_keeps_one_link_and_its_ctime(self):
        self.assertEqual(self.read(), b'previous')
        os.link(self.pins, self.backup)
        self.assertEqual(self.read(), 'untrusted policy file')
        self.backup.unlink()
        time.sleep(0.05)  # the kernel's coarse ctime
        self.during_read = lambda: os.link(self.pins, self.backup)
        self.assertEqual(self.read(), 'policy file raced')

    def test_only_the_packaged_pin_list_is_read_as_a_package_file(self):
        tree = ast.parse((ROOT / 'scripts/lib/aegis_auto_foreign_policy.py').read_text())
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and
                 any(keyword.arg == 'package' for keyword in node.keywords)]
        self.assertEqual([ast.unparse(call) for call in calls],
                         ['trusted_read(Path(__file__).with_name(UFW_PIN_FILE), package=True)'])


class SettleBeforeUnpack(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        for name in ('run/systemd/system', 'proc/1', 'bin'):
            (self.root / name).mkdir(parents=True)
        self.guard = self.root / 'device-guard.conf'
        self.guard.write_text('armed=1\n')
        # A fake clock: each sleep is one second of uptime and one state row.
        (self.root / 'clock').write_text('1000')
        for name, body in (
                ('sleep', 'echo $(($(cat R/clock) + $1)) > R/clock\n'),
                ('cut', 'cat R/clock\n'),
                ('stat', 'case "$3" in /) echo 8:2 ;; *) cat R/proc/1/root ;; esac\n'),
                ('systemctl', 'n=$(($(cat R/clock) - 1000)); row=$(sed -n "$((n + 1))p" R/states)\n'
                              '[ -n "$row" ] || row=$(tail -n 1 R/states)\n'
                              'echo $n >> R/asked; set -- "$3" $row\n'
                              'case "$1" in SubState) echo $2 ;; *) echo ${3}000000 ;; esac\n')):
            tool = self.root / 'bin' / name
            tool.write_text('#!/bin/sh\n' + body.replace('R/', str(self.root) + '/'))
            tool.chmod(0o755)
        (self.root / 'proc/1/root').write_text('8:2\n')

    def settle(self, *states):
        (self.root / 'clock').write_text('1000')
        (self.root / 'states').write_text('\n'.join(states) + '\n')
        script = FRAGMENT.read_text()
        for old, new in (('PATH=/usr/sbin:/usr/bin:/sbin:/bin', 'PATH=%s:/usr/bin:/bin' % (self.root / 'bin')),
                         ('/var/lib/aegis-install/client/device-guard.conf', str(self.guard)),
                         ('/run/systemd/system', str(self.root / 'run/systemd/system'))):
            self.assertEqual(script.count(old), 1, old)
            script = script.replace(old, new)
        done = subprocess.run(['/bin/sh', '-c', script], capture_output=True, text=True, timeout=120)
        self.err = done.stderr
        self.slept = int((self.root / 'clock').read_text()) - 1000
        return done.returncode == 0

    def test_a_settled_or_stopped_client_is_not_waited_for(self):
        for state in ('running 980', 'dead 0', 'failed 999'):
            with self.subTest(state=state):
                self.assertTrue(self.settle(state), self.err)
                self.assertEqual(self.slept, 0)

    def test_a_start_a_stop_and_an_automatic_restart_end_first(self):
        for state in ('condition 0', 'start-pre 0', 'start 0', 'start-post 900', 'auto-restart 900',
                      'stop-sigterm 900', 'stop-post 900', 'reload 900', 'running 1000'):
            with self.subTest(state=state):
                self.assertTrue(self.settle(state, state, state, 'running 900'), self.err)
                self.assertEqual(self.slept, 3)

    def test_a_run_counts_from_its_own_start(self):
        self.assertTrue(self.settle('start-pre 0', 'running 1001'))
        self.assertEqual(self.slept, 21)

    def test_an_unreadable_state_is_not_a_settled_client(self):
        for state in (' ', 'unknown 900', 'running x'):
            with self.subTest(state=state):
                self.assertTrue(self.settle(state, 'dead 0'))
                self.assertEqual(self.slept, 1)

    def test_a_client_that_never_settles_refuses_before_anything_is_replaced(self):
        self.assertFalse(self.settle('auto-restart 900'))
        self.assertEqual(self.slept, 150)
        self.assertIn('nothing was replaced', self.err)
        self.assertIn('systemctl stop aegis-client.service', self.err)

    def test_no_guard_and_a_chroot_do_not_wait(self):
        (self.root / 'proc/1/root').write_text('8:9\n')
        self.assertTrue(self.settle('start-pre 0'))
        (self.root / 'proc/1/root').write_text('')
        self.assertTrue(self.settle('start-pre 0'))
        (self.root / 'proc/1/root').write_text('8:2\n')
        self.assertFalse(self.settle('start-pre 0'))
        self.guard.unlink()
        self.assertTrue(self.settle('start-pre 0'))
        self.assertEqual(self.slept, 0)
        self.guard.symlink_to('/nonexistent')
        self.assertFalse(self.settle('start-pre 0'))

    def test_generated_preinst_settles_before_its_first_effect(self):
        builder = BUILDER.read_text()
        start = builder.index("<<'PY'\n", builder.index('\nwrite_client_preinst() {')) + len("<<'PY'\n")
        program = builder[start:builder.index('\nPY\n', start) + 1]
        self.assertEqual(program.count("SETTLE = ''\n"), 1)
        roster = builder[builder.index('\nwrite_client_upgrade_roster() {'):
                         builder.index('\nwrite_client_preinst() {')]
        line = next(line for line in roster.splitlines() if 'client-preinst-settle.sh' in line)
        namespace = {'body': program, 'source': ROOT}
        exec(line.strip(), namespace)
        tree = ast.parse(namespace['body'])
        settle = next(node.value for node in tree.body if isinstance(node, ast.Assign) and
                      node.targets[0].id == 'SETTLE')
        self.assertEqual(settle.value, FRAGMENT.read_text())
        namespace['body'] = 'no hook here'
        exec(line.strip(), namespace)
        self.assertEqual(namespace['body'], 'no hook here')
        last = tree.body[-1]
        self.assertIsInstance(last, ast.Try)
        upgrade = last.body[0]
        self.assertEqual(ast.unparse(upgrade.test), "ACTION == 'upgrade'")
        self.assertIn("['/bin/sh', '-c', SETTLE]", ast.unparse(upgrade.body[0]))
        self.assertTrue(ast.unparse(upgrade.body[0]).startswith('need(not subprocess.run('))
        self.assertEqual(ast.unparse(upgrade.body[-1]), 'arm_upgrade_handoff()')


if __name__ == '__main__':
    unittest.main()
