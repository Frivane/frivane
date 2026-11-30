#!/usr/bin/env python3
"""Orphan terminal registration recovery must not collide with the live monitor.

native39 r22c (6 November 2026): selector #35 left a wide-redirect terminal
registration pending (finalized and stopped, never sealed) and the next
full-wide-tun begin-capture ran `recover-incomplete`. Its unconditional
`aegis-device-egress-guard.sh block` and guard flock made it an unleased
guard-lock holder; the live foreign-policy monitor (refusal line 800,
`_transition_facts`) published sticky `leak_possible` and the recovery
refused. A proved deny must now be retired without any guard write or flock;
an unproved deny keeps the original enforced block. No root or PID 1 is used:
absolute paths are remapped into a temporary tree and every effect is recorded.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
UNIT_ID = '8e363119db23c1ab0cd8a5b473cce42499fd69af8c1dc334c35069fa9afc56b4'
UNIT = 'aegis-auto@' + UNIT_ID + '.service'
NEW_UNIT = 'aegis-auto@' + 'a' * 64 + '.service'
BOOT = '33e16b0a-4eea-45e9-a769-6980bce7916b'
CONFIG_BYTES = b'{"schema":"aegis_auto_terminal_source_v1"}\n'

GUARDIAN = '''import pathlib
STOP_INTENT = pathlib.Path(%(stop)r)
GRANT = pathlib.Path(%(grant)r)
def own_source():
    pass
def _held_lock(fd, path):
    pass
def _semantic_policy_readback(*, deadline=None):
    return b'state', b'[]'
def _no_client_grant(projection):
    if GRANT.exists():
        raise RuntimeError('client_binding_retained')
    return True
def _boot_private_owners_absent(deadline):
    pass
'''


def load_register():
    spec = importlib.util.spec_from_file_location(
        'terminal_register_under_test', ROOT / 'scripts/lib/aegis_auto_terminal_register.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RecoverIncomplete(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.map = {'/var/lib/aegis-install/client': base / 'client',
                    '/var/lib/aegis-auto/control': base / 'control',
                    '/usr/local/lib/aegis/helpers': base / 'helpers',
                    '/etc/aegis-auto-terminal-source.json': base / 'source.json'}
        for path in (base / 'client', base / 'control', base / 'helpers/lib'):
            path.mkdir(parents=True)
        (base / 'source.json').write_bytes(CONFIG_BYTES)
        (base / 'client/device-guard.conf.lock').write_bytes(b'')
        self.grant = base / 'grant'
        self.guardian = (GUARDIAN % {'stop': str(base / 'client/auto-stop-intent.json'),
                                     'grant': str(self.grant)}).encode()
        (base / 'helpers/lib/aegis_auto_guardian.py').write_bytes(self.guardian)
        self.install = base / 'client/auto-guardian-install.json'
        self.install.write_text(json.dumps(
            {'guardian_sha256': hashlib.sha256(self.guardian).hexdigest()}))
        self.pending = base / 'client' / ('auto-terminal-registration-pending-' + UNIT_ID + '.json')
        self.pending_raw = (json.dumps(
            {'schema': 'aegis_auto_terminal_registration_pending_v1', 'boot_id': BOOT,
             'unit': UNIT, 'source_sha256': hashlib.sha256(CONFIG_BYTES).hexdigest()},
            sort_keys=True, separators=(',', ':')) + '\n').encode()
        self.pending.write_bytes(self.pending_raw)
        self.lock_identity = (1, 2)  # a root-owned 0600 lock (non-root test host)
        self.commands = []
        self.flocks = []
        self.cleaned = []
        self.module = load_register()

    def remap(self, *parts):
        text = str(Path(*parts))
        for prefix, target in self.map.items():
            if text == prefix or text.startswith(prefix + '/'):
                return Path(str(target) + text[len(prefix):])
        return Path(text)

    def held(self, path, maximum, mode):
        path = self.remap(path)
        return path.read_bytes()

    def command(self, args, *, timeout=5):
        self.commands.append(tuple(args))
        if args[:2] == ['/usr/bin/systemctl', 'show'] and args[2].startswith('aegis-auto-terminal-'):
            return 'Job=\n'
        if args[:2] == ['/usr/bin/systemctl', 'show']:
            return ('ActiveState=inactive\nSubState=dead\nJob=\nMainPID=0\nControlPID=0\n'
                    'NFileDescriptorStore=0\nControlGroup=\nLoadState=not-found\n')
        return ''

    def cleanup(self, unit):
        self.cleaned.append(unit)
        compensated = self.pending.with_name(self.pending.name.replace('-pending-', '-compensated-'))
        compensated.write_bytes((json.dumps({
            'schema': 'aegis_auto_terminal_registration_compensated_v1',
            'pending_sha256': hashlib.sha256(self.pending_raw).hexdigest(),
            'unit': unit, 'source_sha256': hashlib.sha256(CONFIG_BYTES).hexdigest()},
            sort_keys=True, separators=(',', ':')) + '\n').encode())
        self.pending.unlink()

    def run_recovery(self):
        m = self.module
        patches = [mock.patch.object(m, 'Path', side_effect=self.remap),
                   mock.patch.object(m, 'INSTALL', self.install),
                   mock.patch.object(m, 'CONFIG', self.map['/etc/aegis-auto-terminal-source.json']),
                   mock.patch.object(m, 'held', side_effect=self.held),
                   mock.patch.object(m, 'command', side_effect=self.command),
                   mock.patch.object(m, 'config', return_value={}),
                   mock.patch.object(m, 'observer_ready', return_value=None),
                   mock.patch.object(m, 'orphan_cgroup_empty', return_value=None),
                   mock.patch.object(m, 'cleanup', side_effect=self.cleanup),
                   mock.patch.object(m.fcntl, 'flock', side_effect=lambda *a: self.flocks.append(a))]
        if hasattr(m, '_guard_lock_identity'):
            patches.append(mock.patch.object(m, '_guard_lock_identity',
                                             side_effect=lambda: self.lock_identity))
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        m.recover_incomplete(NEW_UNIT)

    def blocks(self):
        return [c for c in self.commands if c[-1:] == ('block',)]

    def test_proved_deny_retires_orphan_without_guard_write_or_flock(self):
        self.run_recovery()
        self.assertEqual(self.blocks(), [], 'no egress-guard block under a live monitor')
        self.assertEqual(self.flocks, [], 'no anonymous guard-lock holder')
        self.assertEqual(self.cleaned, [UNIT])
        self.assertFalse(self.pending.exists())

    def test_missing_or_replaced_guard_lock_takes_the_locked_path(self):
        self.lock_identity = None
        self.run_recovery()  # the locked path opens the (fixture) lock and retires
        self.assertEqual(len(self.blocks()), 1)
        self.assertEqual(len(self.flocks), 1)

    def test_guard_lock_identity_refuses_link_and_relaxed_modes(self):
        m = self.module
        lock = Path(self.tmp.name) / 'client/device-guard.conf.lock'
        lock.chmod(0o644)
        link = Path(self.tmp.name) / 'lock-link'
        link.symlink_to(lock)
        real_lstat = os.lstat
        for target in (lock, link, Path(self.tmp.name) / 'absent'):
            with self.subTest(target=target.name), \
                 mock.patch.object(m.os, 'lstat', side_effect=lambda _p, t=target: real_lstat(t)):
                self.assertIsNone(m._guard_lock_identity())

    def test_unproved_deny_keeps_the_enforced_block_and_refuses(self):
        self.grant.write_bytes(b'')
        with self.assertRaisesRegex(RuntimeError, 'client_binding_retained'):
            self.run_recovery()
        self.assertEqual(len(self.blocks()), 1)
        self.assertEqual(self.cleaned, [])
        self.assertTrue(self.pending.exists())

    def test_changed_guardian_still_enforces_block_before_refusing(self):
        self.install.write_text(json.dumps({'guardian_sha256': '0' * 64}))
        with self.assertRaisesRegex(Exception, 'terminal_orphan_guardian_changed'):
            self.run_recovery()
        self.assertEqual(len(self.blocks()), 1)
        self.assertEqual(self.cleaned, [])
        self.assertTrue(self.pending.exists())


if __name__ == '__main__':
    unittest.main()
