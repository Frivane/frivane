#!/usr/bin/env python3
"""Inert source-swap and partial-root-move recovery controls."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

source = Path(__file__).with_name('quarantine-weak-backup-hosts.py')
spec = importlib.util.spec_from_file_location('quarantine_weak_hosts', source)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class QuarantineControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.backups = self.root / 'backups'
        self.backups.mkdir()
        self.quarantine = self.root / 'root-private'
        self.recoveries = self.root / 'recoveries'
        self.recoveries.mkdir()
        self.rows = []
        for v in range(25, 30):
            app = self.backups / f'AEGIS.app.replaced-{v}-20261023T180034Z'
            host = app / 'Contents/MacOS/aegis-ne-host'
            host.parent.mkdir(parents=True)
            payload = f'host{v}'.encode()
            host.write_bytes(payload)
            zip_path = self.recoveries / f'v{v}.zip'
            zip_path.write_bytes(f'zip{v}'.encode())
            zip_sha = m.sha(zip_path)
            receipt = self.recoveries / f'v{v}.json'
            receipt.write_text(json.dumps({'commit': 'f' * 40,
                                           'bundle_version': str(v),
                                           'stapled_zip_sha256': zip_sha}))
            self.rows.append({'version': v, 'app': str(app), 'host_size': len(payload),
                              'host_sha256': hashlib.sha256(payload).hexdigest(),
                              'cdhash': 'c' * 40, 'ledger_commit': 'f' * 40,
                              'stapled_zip': str(zip_path), 'stapled_zip_sha256': zip_sha,
                              'receipt': str(receipt), 'receipt_sha256': m.sha(receipt)})
        self.manifest = self.root / 'manifest.json'
        self.manifest.write_text(json.dumps({'schema': 'aegis_weak_backup_host_identity_v1',
                                             'rows': self.rows}))
        patches = [patch.object(m, 'BACKUPS', self.backups),
                   patch.object(m, 'QUARANTINE', self.quarantine),
                   patch.object(m, 'MANIFEST_SHA256', m.sha(self.manifest)),
                   patch.object(m, 'version', side_effect=lambda p: str(int(p.name.split('-')[1]))),
                   patch.object(m, 'signature', return_value='c' * 40),
                   patch.object(m, 'stopped'),
                   patch.object(m, 'private_destination',
                                side_effect=lambda: self.quarantine.mkdir(mode=0o700, exist_ok=True)),
                   patch.object(m.os, 'geteuid', return_value=0)]
        for p in patches:
            p.start(); self.addCleanup(p.stop)

    def test_held_host_refuses_same_length_source_swap_after_admission(self):
        row = m.admit(self.manifest)[0]
        (Path(row['app']) / 'Contents/MacOS/aegis-ne-host').write_bytes(b'OTHER!')
        fd = os.open(self.backups, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            with self.assertRaisesRegex(ValueError, 'backup_app_generation_changed|held_host_changed'):
                m.held_source(row, fd, m.stable_directory(os.fstat(fd)))
        finally:
            os.close(fd)

    def test_partial_move_receipt_pins_safe_resume(self):
        first = self.root / 'attempt-r1.json'
        original_rename = os.rename
        calls = 0

        def interrupted(src, dst, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise PermissionError('simulated App Management refusal')
            return original_rename(src, dst, **kwargs)

        with patch.object(m.os, 'rename', side_effect=interrupted), patch.object(
                sys, 'argv', ['quarantine', '--manifest', str(self.manifest),
                              '--execute', '--receipt', str(first)]):
            with self.assertRaises(PermissionError):
                m.main()
        prior = json.loads(first.read_text())
        self.assertEqual([x['version'] for x in prior['moved']], [25])
        self.assertEqual(prior['failed']['version'], 26)
        self.assertTrue((self.quarantine / Path(self.rows[0]['app']).name).is_dir())
        second = self.root / 'attempt-r2.json'
        with patch.object(sys, 'argv', ['quarantine', '--manifest', str(self.manifest),
                                        '--execute', '--receipt', str(second),
                                        '--resume-receipt', str(first),
                                        '--resume-sha256', m.sha(first)]):
            self.assertEqual(m.main(), 0)
        final = json.loads(second.read_text())
        self.assertEqual([x['version'] for x in final['moved']], list(range(25, 30)))
        self.assertEqual(len(list(self.quarantine.iterdir())), 5)
        self.assertEqual(len(list(self.backups.iterdir())), 0)


if __name__ == '__main__':
    unittest.main()
