#!/usr/bin/env python3
"""Rootless custody tests for the exact Python embedded in root-state.sh.

Filesystem syscalls are real, rebased below a private fixture root; only root
UID, /proc identity, monotonic time and PID1 properties are explicit seams.
No installed systemd/root/packet acceptance is claimed.
"""
import ast
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / 'scripts/lib/root-state.sh').read_text().split("<<'PY_RECOVER_INTENT'\n", 1)[1].split('\nPY_RECOVER_INTENT', 1)[0]


class Intent(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='recover-intent-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        # Exclude only the CLI dispatch, execute all production definitions.
        tree = ast.parse(SOURCE.replace('metadata.st_uid == 0',
                                       'metadata.st_uid == os.getuid()'))
        tree.body.pop()
        self.ns = {'__name__': 'intent_test'}
        exec(compile(tree, 'root-state.sh:PY_RECOVER_INTENT', 'exec'), self.ns)
        self.native_identity = self.ns['process_identity']
        self.native_cgroup = self.ns['in_wide_unit']
        self.native_invocation = self.ns['invocation']
        original_open = os.open

        def rebased_open(path, *args, **kwargs):
            return original_open(str(self.root) if path == '/' else path, *args, **kwargs)

        patch = mock.patch('os.open', side_effect=rebased_open)
        patch.start()
        self.addCleanup(patch.stop)
        self.ns.update(boot=lambda: 'boot-a', invocation=lambda: 'a' * 32,
                       process_identity=lambda pid: (1, 'start-a', 0),
                       in_wide_unit=lambda: False)
        self.parent = self.ns['directory'](create=True)
        self.addCleanup(os.close, self.parent)
        self.intent = self.root / 'run/aegis-guard-recover/intent.json'
        now = int(self.ns['time'].monotonic())
        self.record = dict(schema='aegis-guard-recover-v1', boot='boot-a',
                           unit='aegis-wide.service', invocation='a' * 32,
                           pid=os.getpid(), start='start-a', created=now,
                           expires=now + 300, transaction='b' * 64)

    def publish(self, record=None):
        self.intent.write_text(json.dumps(self.record if record is None else record))
        self.intent.chmod(0o600)

    def test_valid_direct_and_nested_without_inherited_environment(self):
        self.publish()
        with mock.patch('os.getppid', return_value=os.getpid()):
            self.ns['check']()
        self.ns['in_wide_unit'] = lambda: True
        self.ns['check']()

    def test_kernel_identity_parser_rejects_zombie_and_foreign_cgroup(self):
        fields = ['R', '1'] + ['0'] * 17 + ['12345']
        for state in ('R', 'Z', 'X'):
            fields[0] = state
            with mock.patch('builtins.open', mock.mock_open(read_data='123 (space ) name) ' + ' '.join(fields))), \
                    mock.patch('os.stat', return_value=SimpleNamespace(st_uid=0)):
                if state == 'R':
                    self.assertEqual(self.native_identity(123), (1, '12345', 0))
                else:
                    with self.assertRaises(ValueError):
                        self.native_identity(123)
        for cgroup, expected in [('0::/system.slice/aegis-wide.service\n', True),
                                 ('1:name=systemd:/system.slice/aegis-wide.service\n', True),
                                 ('0::/user.slice/aegis-wide.service\n', False),
                                 ('0::/system.slice/foreign.service\n', False),
                                 ('0::/system.slice/aegis-wide.service/child\n', False)]:
            with mock.patch('builtins.open', mock.mock_open(read_data=cgroup)):
                self.assertEqual(self.native_cgroup(), expected)

    def test_unrelated_manual_or_unit_cannot_borrow_live_intent(self):
        self.publish()
        with self.assertRaises(ValueError):
            self.ns['check']()
        self.ns['in_wide_unit'] = lambda: True
        self.ns['invocation'] = lambda: 'c' * 32
        with self.assertRaises(ValueError):
            self.ns['check']()

    def test_inactive_unit_has_no_nested_authority(self):
        self.record['invocation'] = ''
        self.ns['invocation'] = lambda: ''
        self.ns['in_wide_unit'] = lambda: True
        self.publish()
        with self.assertRaises(ValueError):
            self.ns['check']()

    def test_pid1_missing_and_inactive_unit_but_not_unknown_active_invocation(self):
        for load, active, value, rc, accepted in [
                ('not-found', 'inactive', '', 0, True),
                ('not-found', 'inactive', '', 1, True),
                ('loaded', 'inactive', '', 0, True),
                ('loaded', 'failed', '', 0, True),
                ('loaded', 'active', 'a' * 32, 0, True),
                ('loaded', 'deactivating', 'a' * 32, 0, True),
                ('loaded', 'active', '', 0, False),
                ('not-found', 'active', '', 1, False),
                ('loaded', 'active', 'bad', 0, False),
                ('loaded', 'active', 'a' * 32, 1, False)]:
            with self.subTest(load=load, active=active, value=value, rc=rc):
                output = 'LoadState=%s\nActiveState=%s\nInvocationID=%s\n' % (load, active, value)
                with mock.patch('subprocess.run', return_value=subprocess.CompletedProcess([], rc, output)):
                    if accepted:
                        self.assertEqual(self.native_invocation(), value)
                    else:
                        with self.assertRaises(ValueError):
                            self.native_invocation()

    def test_stale_foreign_incomplete_and_pid_reused_records(self):
        now = int(self.ns['time'].monotonic())
        variants = [{'boot': 'old-boot'}, {'invocation': 'c' * 32},
                    {'unit': 'foreign.service'}, {'start': 'old-process'},
                    {'schema': 'unknown'}, {'transaction': 'bad'}, {'pid': True},
                    {'created': now - 301, 'expires': now - 1},
                    {'created': now + 10, 'expires': now + 310},
                    {'expires': now + 301}]
        for change in variants:
            with self.subTest(change=change):
                self.publish({**self.record, **change})
                with self.assertRaises(ValueError):
                    self.ns['read_intent'](self.parent)
        self.publish({k: v for k, v in self.record.items() if k != 'start'})
        with self.assertRaises(ValueError):
            self.ns['read_intent'](self.parent)
        self.publish()
        self.ns['process_identity'] = mock.Mock(side_effect=ProcessLookupError)
        with self.assertRaises(ProcessLookupError):
            self.ns['read_intent'](self.parent)
        self.ns['process_identity'] = lambda pid: (1, 'start-a', 1000)
        with self.assertRaises(ValueError):
            self.ns['read_intent'](self.parent)

    def test_bad_file_types_links_modes_and_oversize(self):
        self.publish()
        for mode in (0o644, 0o666, 0o400):
            self.intent.chmod(mode)
            with self.assertRaises(ValueError):
                self.ns['read_intent'](self.parent)
        self.intent.chmod(0o600)
        link = self.intent.with_name('link')
        os.link(self.intent, link)
        with self.assertRaises(ValueError):
            self.ns['read_intent'](self.parent)
        link.unlink()
        self.intent.unlink()
        self.intent.symlink_to('missing')
        with self.assertRaises(OSError):
            self.ns['read_intent'](self.parent)
        self.intent.unlink()
        os.mkfifo(self.intent, 0o600)
        with self.assertRaises(ValueError):
            self.ns['read_intent'](self.parent)
        self.intent.unlink()
        self.intent.write_text('x' * 4097)
        self.intent.chmod(0o600)
        with self.assertRaises(ValueError):
            self.ns['read_intent'](self.parent)

    def test_directory_custody(self):
        self.intent.parent.chmod(0o755)
        with self.assertRaises(ValueError):
            self.ns['directory']()
        self.intent.parent.chmod(0o700)
        self.intent.parent.rename(self.intent.parent.with_name('real'))
        self.intent.parent.symlink_to('real')
        with self.assertRaises(OSError):
            self.ns['directory']()

    def test_writer_retries_crash_cleans_failure_and_requires_proof(self):
        self.publish({**self.record, 'boot': 'previous-boot'})

        def helper(args, env):
            record = self.ns['read_intent'](self.parent)
            self.assertEqual(record['pid'], os.getpid())
            self.assertEqual(env['AEGIS_WIDE_DISABLE_CLIENT_ACTION'], 'stop')
            self.assertEqual(args, ['/trusted/helper'])
            return subprocess.CompletedProcess(args, 1)

        with mock.patch('os.geteuid', return_value=0), \
                mock.patch('subprocess.run', side_effect=helper):
            self.assertEqual(self.ns['run']('/trusted/helper'), 1)
            self.assertFalse(self.intent.exists())
            self.assertEqual(self.ns['run']('/trusted/helper'), 1)
            self.assertFalse(self.intent.exists())

    def test_writer_cannot_overlap_or_follow_untrusted_leaf(self):
        # Another independent open-file description holds the directory lock.
        self.ns['fcntl'].flock(self.parent, self.ns['fcntl'].LOCK_EX)
        with mock.patch('os.geteuid', return_value=0), \
                mock.patch('subprocess.run') as helper:
            with self.assertRaises(BlockingIOError):
                self.ns['run']('/trusted/helper')
            helper.assert_not_called()
        self.ns['fcntl'].flock(self.parent, self.ns['fcntl'].LOCK_UN)
        self.intent.symlink_to('missing')
        with mock.patch('os.geteuid', return_value=0), \
                mock.patch('subprocess.run') as helper:
            with self.assertRaises(OSError):
                self.ns['run']('/trusted/helper')
            helper.assert_not_called()


if __name__ == '__main__':
    unittest.main()
