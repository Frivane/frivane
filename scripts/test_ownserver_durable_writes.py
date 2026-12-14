#!/usr/bin/env python3
"""Installer writes survive a power cut right after they return.

Regression for the 0.3.52 install test (12 Dec 2026): the server lost power
13 s after an install, and /etc/aegis-own/authority-key.pem was 0 bytes.
copy_authority_key used shutil.copy2 without fsync; the authority then
looped on "invalid authority outer key". Every key, config and state write
must be: temporary file, fsync of the file, rename, fsync of the directory.

Rootless: a temporary directory stands in for /etc/aegis-own; no systemd,
services or host files are touched.
"""
import importlib.util
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    'own_server_installer_durable', ROOT / 'aegis-provision/installer/install-own-server.py')
INSTALLER = importlib.util.module_from_spec(SPEC)
with mock.patch.dict(os.environ):
    SPEC.loader.exec_module(INSTALLER)

KEY = (b"-----BEGIN PRIVATE KEY-----\n"
       b"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg" + b"A" * 40 + b"\n"
       b"-----END PRIVATE KEY-----\n")


class Recorder:
    """Records open/write/fsync/rename/close in call order, then runs them."""

    def __init__(self):
        self.events = []
        self.names = {}
        self.real = {name: getattr(os, name) for name in ('open', 'write', 'fsync', 'replace', 'close')}

    def open(self, path, flags, mode=0o777, *args, **kwargs):
        fd = self.real['open'](path, flags, mode, *args, **kwargs)
        self.names[fd] = Path(os.fsdecode(path))
        return fd

    def write(self, fd, data):
        self.events.append(('write', self.names.get(fd)))
        return self.real['write'](fd, data)

    def fsync(self, fd):
        self.events.append(('fsync', self.names.get(fd)))
        return self.real['fsync'](fd)

    def replace(self, source, target):
        self.events.append(('replace', Path(source), Path(target)))
        return self.real['replace'](source, target)

    def close(self, fd):
        self.names.pop(fd, None)
        return self.real['close'](fd)

    def patches(self):
        return [mock.patch.object(INSTALLER.os, name, getattr(self, name))
                for name in ('open', 'write', 'fsync', 'replace', 'close')]


def run_recorded(function, *args):
    recorder = Recorder()
    patches = recorder.patches()
    for item in patches:
        item.start()
    try:
        function(*args)
    finally:
        for item in reversed(patches):
            item.stop()
    return recorder.events


class DurableWrites(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='aegis-durable-')
        self.etc = Path(self.tmp.name) / 'etc'
        self.etc.mkdir()
        self.patches = [mock.patch.object(INSTALLER, 'ETC', self.etc),
                        mock.patch.object(INSTALLER, 'chown', lambda path, user, group, mode: os.chmod(path, mode))]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.tmp.cleanup()

    def assert_durable(self, events, target):
        """write, fsync(temporary), rename over target, fsync(directory)."""
        renames = [e for e in events if e[0] == 'replace' and e[2] == target]
        self.assertEqual(len(renames), 1, events)
        temporary = renames[0][1]
        self.assertEqual(temporary.parent, target.parent)
        at = events.index(renames[0])
        before, after = events[:at], events[at + 1:]
        self.assertIn(('write', temporary), before, 'bytes not written to a new inode')
        last_write = max(i for i, e in enumerate(before) if e == ('write', temporary))
        self.assertIn(('fsync', temporary), before[last_write:], 'file not fsynced before rename')
        self.assertIn(('fsync', target.parent), after, 'directory not fsynced after rename')
        self.assertFalse(temporary.exists())

    def test_authority_key_copy_is_fsynced_and_renamed(self):
        (self.etc / 'server-key.pem').write_bytes(KEY)
        events = run_recorded(INSTALLER.copy_authority_key)
        target = self.etc / 'authority-key.pem'
        self.assert_durable(events, target)
        self.assertEqual(target.read_bytes(), KEY)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

    def test_authority_key_copy_refuses_an_empty_source(self):
        (self.etc / 'server-key.pem').write_bytes(b'')
        with self.assertRaises(INSTALLER.Fail) as caught:
            INSTALLER.copy_authority_key()
        self.assertEqual(caught.exception.code, 'certs_missing')
        self.assertFalse((self.etc / 'authority-key.pem').exists())

    def test_write_exact_is_atomic_and_keeps_an_existing_mode(self):
        target = self.etc / 'server.toml'
        target.write_bytes(b'old')
        os.chmod(target, 0o640)
        events = run_recorded(INSTALLER.write_exact, target, b'new', 0o600)
        self.assert_durable(events, target)
        self.assertEqual(target.read_bytes(), b'new')
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)

    def test_write_exact_failure_keeps_the_old_file(self):
        target = self.etc / 'authority.toml'
        target.write_bytes(b'old')
        with mock.patch.object(INSTALLER.os, 'fsync', side_effect=OSError(5, 'EIO')):
            with self.assertRaises(OSError):
                INSTALLER.write_exact(target, b'new', 0o600)
        self.assertEqual(target.read_bytes(), b'old')
        self.assertEqual(sorted(p.name for p in self.etc.iterdir()), ['authority.toml'])

    def test_place_file_fsyncs_the_directory(self):
        target = self.etc / 'firewall.load'
        with mock.patch.object(INSTALLER.shutil, 'chown'):
            events = run_recorded(INSTALLER.place_file, target, b'#!/bin/sh\n', 0o755, 'firewall', True)
        self.assert_durable(events, target)

    def test_state_json_is_durable(self):
        state = Path(self.tmp.name) / 'state.json'
        payload = {'advertise': '192.0.2.1', 'binary_sha256': 'ab' * 32, 'enroll_port': 9445,
                   'product_mode': 'full-wide-tun', 'digest': 'cd' * 32, 'relay_port': 443}
        with mock.patch.object(INSTALLER, 'STATE', state), mock.patch.object(INSTALLER.shutil, 'chown'):
            events = run_recorded(INSTALLER.write_state, payload)
        self.assert_durable(events, state)

    def test_repair_restores_an_empty_authority_key(self):
        (self.etc / 'server-key.pem').write_bytes(KEY)
        (self.etc / 'authority-key.pem').write_bytes(b'')
        self.assertTrue(INSTALLER.repair_authority_key())
        self.assertEqual((self.etc / 'authority-key.pem').read_bytes(), KEY)
        self.assertFalse(INSTALLER.repair_authority_key())

    def test_repair_restores_a_missing_authority_key(self):
        (self.etc / 'server-key.pem').write_bytes(KEY)
        self.assertTrue(INSTALLER.repair_authority_key())
        self.assertEqual((self.etc / 'authority-key.pem').read_bytes(), KEY)

    def test_repair_never_copies_from_a_lost_server_key(self):
        (self.etc / 'server-key.pem').write_bytes(b'')
        (self.etc / 'authority-key.pem').write_bytes(b'')
        self.assertFalse(INSTALLER.repair_authority_key())
        self.assertEqual((self.etc / 'authority-key.pem').read_bytes(), b'')
        (self.etc / 'server-key.pem').unlink()
        self.assertFalse(INSTALLER.repair_authority_key())

    def test_reuse_repairs_before_starting_the_authority(self):
        (self.etc / 'server-key.pem').write_bytes(KEY)
        (self.etc / 'authority-key.pem').write_bytes(b'')
        state = Path(self.tmp.name) / 'state.json'
        state.write_text('{"enroll_port": 9445}')
        calls = []

        def run(argv, **_kw):
            calls.append((tuple(argv), (self.etc / 'authority-key.pem').read_bytes() == KEY))
            raise INSTALLER.Fail('command_failed', 'stop here', False)

        with mock.patch.object(INSTALLER, 'STATE', state), \
                mock.patch.object(INSTALLER, 'load_journal', return_value={}), \
                mock.patch.object(INSTALLER, 'systemctl_exec') as exec_, \
                mock.patch.object(INSTALLER, 'run', side_effect=run):
            with self.assertRaises(INSTALLER.Fail):
                INSTALLER.commit_reuse({'device_id': 'd', 'invitation_sha256': 'ab' * 32})
        exec_.assert_called_once()
        self.assertEqual(calls[0][0], ('systemctl', 'restart', 'aegis-own-authority.service'))
        self.assertTrue(calls[0][1], 'authority started before its key was repaired')

    def test_authority_unit_stops_on_a_configuration_exit(self):
        text = INSTALLER.authority_unit_text(9445)
        self.assertIn('Restart=on-failure\n', text)
        self.assertIn('RestartPreventExitStatus=78\n', text)

    def test_no_unsynced_copy_left_in_the_installer(self):
        source = (ROOT / 'aegis-provision/installer/install-own-server.py').read_text()
        self.assertNotIn('shutil.copy2(', source)
        self.assertNotIn('shutil.copyfile(', source)


if __name__ == '__main__':
    unittest.main()
