#!/usr/bin/env python3
"""Inert guard tests: all paths are isolated temporary fixtures."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
import types
import unittest
from unittest import mock

SOURCE = Path(__file__).with_name('guard.py')
spec = importlib.util.spec_from_file_location('runner_workspace_guard', SOURCE)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='aegis-runner-guard-')
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.workspace = base / 'runner' / 'aegis' / 'aegis'
        self.workspace.mkdir(parents=True)
        # The dedicated guest intentionally uses umask 0002.  Make the inert
        # fixture model the runner's admitted 0755 ancestry explicitly instead
        # of inheriting the test process umask.
        for path in (self.workspace.parent.parent, self.workspace.parent,
                     self.workspace):
            path.chmod(0o755)
        self.quarantine = base / 'quarantine'
        self.quarantine.mkdir(mode=0o700)
        self.uid, self.gid = os.getuid(), os.getgid()
        self.real_directory = guard.directory
        self.real_stat = os.stat

    def directory(self, path, uid, gid=None, mode=None):
        if path == self.quarantine:
            uid = self.uid
            gid = self.gid
        return self.real_directory(path, uid, gid, mode)

    def run_guard(self, mounts=None):
        with mock.patch.object(guard, 'directory', side_effect=self.directory):
            return guard.repair_at(self.workspace, self.quarantine,
                                   self.uid, self.gid, mounts or set())

    def good_git(self):
        git = self.workspace / '.git'
        git.mkdir()
        (git / 'objects').mkdir()
        (git / 'refs').mkdir()
        (git / 'HEAD').write_text('ref: refs/heads/main\n')
        (git / 'config').write_text('[core]\n')

    def test_healthy_checkout_remains_same_inode(self):
        self.good_git()
        before = self.workspace.stat().st_ino
        self.assertEqual(self.run_guard(), 'HEALTHY')
        self.assertEqual(self.workspace.stat().st_ino, before)
        self.assertFalse(list(self.quarantine.iterdir()))

    def test_empty_workspace_remains_same_inode(self):
        before = self.workspace.stat().st_ino
        self.assertEqual(self.run_guard(), 'HEALTHY')
        self.assertEqual(self.workspace.stat().st_ino, before)

    def test_missing_git_is_quarantined_with_metadata_only(self):
        (self.workspace / 'private.txt').write_text('do-not-include-this-secret')
        original = self.workspace.stat().st_ino
        self.assertEqual(self.run_guard(), 'QUARANTINED')
        self.assertNotEqual(self.workspace.stat().st_ino, original)
        self.assertEqual(list(self.workspace.iterdir()), [])
        receipts = list(self.quarantine.glob('*.complete.json'))
        self.assertEqual(len(receipts), 1)
        row = json.loads(receipts[0].read_text())
        self.assertEqual(row['reason'], 'missing_or_invalid_git')
        self.assertNotIn('do-not-include-this-secret', receipts[0].read_text())
        retained = self.quarantine / row['quarantine_name']
        self.assertEqual((retained / 'private.txt').read_text(), 'do-not-include-this-secret')
        self.assertEqual(retained.stat().st_ino, original)

    def test_intent_file_and_directory_are_synced_before_rename(self):
        (self.workspace / 'old').write_text('x')
        events = []
        real_fsync = os.fsync
        real_rename = os.rename

        def observed_fsync(fd):
            events.append(('fsync', stat.S_ISDIR(os.fstat(fd).st_mode)))
            return real_fsync(fd)

        def observed_rename(*args, **kwargs):
            events.append(('rename', None))
            return real_rename(*args, **kwargs)

        with mock.patch.object(guard.os, 'fsync', side_effect=observed_fsync), \
             mock.patch.object(guard.os, 'rename', side_effect=observed_rename):
            self.assertEqual(self.run_guard(), 'QUARANTINED')
        before_rename = events[:events.index(('rename', None))]
        self.assertIn(('fsync', False), before_rename)
        self.assertIn(('fsync', True), before_rename)

    def test_mountinfo_escapes_are_decoded_before_mount_refusal(self):
        encoded = str(self.workspace / 'nested mount').replace(' ', r'\040')
        row = f'36 25 0:32 / {encoded} rw,relatime - tmpfs tmpfs rw\n'
        with mock.patch('builtins.open', mock.mock_open(read_data=row)):
            mounts = guard.mountpoints()
        decoded = str(self.workspace / 'nested mount')
        self.assertIn(decoded, mounts)
        with self.assertRaisesRegex(guard.Refused, 'workspace_mountpoint'):
            self.run_guard(mounts)

    def test_post_rename_inode_mismatch_refuses_without_complete_receipt(self):
        (self.workspace / 'old').write_text('x')
        real_stat = os.stat

        def mismatched_stat(path, *args, **kwargs):
            row = real_stat(path, *args, **kwargs)
            if (isinstance(path, str) and path.startswith('checkout-') and
                    kwargs.get('dir_fd') is not None):
                fields = {name: getattr(row, name) for name in
                          ('st_mode', 'st_dev', 'st_ino', 'st_nlink', 'st_uid',
                           'st_gid', 'st_blocks')}
                fields['st_ino'] += 1
                return types.SimpleNamespace(**fields)
            return row

        with mock.patch.object(guard.os, 'stat', side_effect=mismatched_stat):
            with self.assertRaisesRegex(guard.Refused, 'quarantined_workspace_mismatch'):
                self.run_guard()
        self.assertFalse(list(self.quarantine.glob('*.complete.json')))

    def test_malformed_git_head_is_quarantined(self):
        self.good_git()
        (self.workspace / '.git' / 'HEAD').write_text('broken\n')
        self.assertEqual(self.run_guard(), 'QUARANTINED')

    def test_git_component_wrong_type_is_quarantined(self):
        self.good_git()
        (self.workspace / '.git' / 'config').unlink()
        (self.workspace / '.git' / 'config').mkdir()
        self.assertEqual(self.run_guard(), 'QUARANTINED')

    def test_foreign_owner_is_quarantined(self):
        self.good_git()
        (self.workspace / 'rootfile').write_text('opaque')

        def owned_stat(path, *args, **kwargs):
            row = self.real_stat(path, *args, **kwargs)
            if path == 'rootfile' and kwargs.get('dir_fd') is not None:
                fields = {name: getattr(row, name) for name in
                          ('st_mode', 'st_dev', 'st_ino', 'st_nlink', 'st_uid', 'st_gid', 'st_blocks')}
                fields['st_uid'] = 0
                return types.SimpleNamespace(**fields)
            return row

        with mock.patch.object(guard.os, 'stat', side_effect=owned_stat):
            self.assertEqual(self.run_guard(), 'QUARANTINED')

    def test_symlink_and_external_hardlink_refuse_without_quarantine(self):
        (self.workspace / 'link').symlink_to('/etc/passwd')
        with self.assertRaisesRegex(guard.Refused, 'symlink_entry'):
            self.run_guard()
        self.assertFalse(list(self.quarantine.iterdir()))
        (self.workspace / 'link').unlink()
        (self.workspace / 'one').write_text('x')
        os.link(self.workspace / 'one', Path(self.temp.name) / 'outside')
        with self.assertRaisesRegex(guard.Refused, 'hardlinked_entry'):
            self.run_guard()
        self.assertFalse(list(self.quarantine.iterdir()))

    def test_healthy_checkout_with_internal_hardlinks_remains_same_inode(self):
        self.good_git()
        target = self.workspace / 'target' / 'release'
        target.mkdir(parents=True)
        (target / 'artifact').write_text('cargo output')
        os.link(target / 'artifact', target / 'artifact-copy')
        before = self.workspace.stat().st_ino
        self.assertEqual(self.run_guard(), 'HEALTHY')
        self.assertEqual(self.workspace.stat().st_ino, before)
        self.assertEqual((target / 'artifact').stat().st_ino,
                         (target / 'artifact-copy').stat().st_ino)
        self.assertFalse(list(self.quarantine.iterdir()))

    def test_group_writable_parent_and_wrong_gid_refuse(self):
        parent = self.workspace.parent
        parent.chmod(0o775)
        try:
            with self.assertRaisesRegex(guard.Refused, 'unsafe_directory'):
                self.run_guard()
        finally:
            parent.chmod(0o755)
        original = Path.lstat

        def wrong_gid(path, *args, **kwargs):
            row = original(path, *args, **kwargs)
            if path == parent:
                fields = {name: getattr(row, name) for name in
                          ('st_mode', 'st_dev', 'st_ino', 'st_nlink', 'st_uid', 'st_gid')}
                fields['st_gid'] += 1
                return types.SimpleNamespace(**fields)
            return row

        with mock.patch.object(Path, 'lstat', wrong_gid):
            with self.assertRaisesRegex(guard.Refused, 'unsafe_directory'):
                self.run_guard()
        self.assertFalse(list(self.quarantine.iterdir()))

    def test_mount_and_cross_device_refuse_before_effect(self):
        (self.workspace / 'old').write_text('x')
        with self.assertRaisesRegex(guard.Refused, 'workspace_mountpoint'):
            self.run_guard({str(self.workspace / 'old')})
        self.assertFalse(list(self.quarantine.iterdir()))

        def wrong_device(path, *args, **kwargs):
            row = self.real_stat(path, *args, **kwargs)
            if path == 'old' and kwargs.get('dir_fd') is not None:
                fields = {name: getattr(row, name) for name in
                          ('st_mode', 'st_dev', 'st_ino', 'st_nlink', 'st_uid', 'st_gid', 'st_blocks')}
                fields['st_dev'] += 1
                return types.SimpleNamespace(**fields)
            return row

        with mock.patch.object(guard.os, 'stat', side_effect=wrong_device):
            with self.assertRaisesRegex(guard.Refused, 'cross_device_entry'):
                self.run_guard()
        self.assertFalse(list(self.quarantine.iterdir()))

    def test_byte_and_entry_bounds_refuse_before_effect(self):
        (self.workspace / 'old').write_bytes(b'x' * 4096)
        with mock.patch.object(guard, 'MAX_ALLOCATED_BYTES', 1):
            with self.assertRaisesRegex(guard.Refused, 'workspace_byte_bound'):
                self.run_guard()
        with mock.patch.object(guard, 'MAX_ENTRIES', 0):
            with self.assertRaisesRegex(guard.Refused, 'workspace_scan_bound'):
                self.run_guard()
        self.assertFalse(list(self.quarantine.iterdir()))

    def test_caller_arguments_and_environment_are_not_authority(self):
        with mock.patch.object(guard.os, 'geteuid', return_value=0), \
             mock.patch.object(guard.pwd, 'getpwnam', return_value=types.SimpleNamespace(
                 pw_uid=self.uid, pw_gid=self.gid)), \
             mock.patch.object(guard.sys, 'argv', ['guard.py', '/tmp/attacker']), \
             mock.patch.dict(os.environ, {'AEGIS_WORKSPACE': '/tmp/attacker'}):
            with self.assertRaisesRegex(guard.Refused, 'root_no_arguments_required'):
                guard.repair()
        self.assertFalse(list(self.quarantine.iterdir()))


if __name__ == '__main__':
    unittest.main()
