#!/usr/bin/env python3
"""Inert tests for pinned PowerShell admission and safe extraction."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest

SOURCE = Path(__file__).with_name('install_pinned_powershell.py')
spec = importlib.util.spec_from_file_location('aegis_pinned_powershell', SOURCE)
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class PinnedPowerShellTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='aegis-pwsh-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def archive(self, members):
        path = self.root / 'fixture.tar.gz'
        with tarfile.open(path, 'w:gz') as bundle:
            for name, kind, data in members:
                row = tarfile.TarInfo(name)
                if kind == 'dir':
                    row.type = tarfile.DIRTYPE
                    row.mode = 0o775
                    bundle.addfile(row)
                elif kind == 'file':
                    row.size = len(data)
                    row.mode = 0o775 if name == 'pwsh' else 0o664
                    bundle.addfile(row, io.BytesIO(data))
                elif kind == 'symlink':
                    row.type = tarfile.SYMTYPE
                    row.linkname = data.decode()
                    bundle.addfile(row)
        return path

    def test_exact_digest_and_regular_tree_are_admitted(self):
        archive = self.archive([('Modules', 'dir', b''),
                                ('Modules/a.psd1', 'file', b'module'),
                                ('pwsh', 'file', b'fake')])
        raw = archive.read_bytes()
        installer.verify_archive(archive, len(raw), hashlib.sha256(raw).hexdigest())
        output = self.root / 'output'
        output.mkdir()
        installer.safe_extract(archive, output, os.getuid(), os.getgid())
        self.assertEqual((output / 'pwsh').read_bytes(), b'fake')
        self.assertFalse((output / 'Modules').stat().st_mode & 0o022)

    def test_digest_mismatch_is_refused(self):
        archive = self.archive([('pwsh', 'file', b'fake')])
        with self.assertRaisesRegex(installer.Refused, 'archive_sha256_mismatch'):
            installer.verify_archive(archive, archive.stat().st_size, '0' * 64)

    def test_private_copy_remains_bound_after_source_replacement(self):
        archive = self.archive([('pwsh', 'file', b'original')])
        raw = archive.read_bytes()
        private = self.root / 'private.tar.gz'
        installer.copy_verified_archive(
            archive, private, len(raw), hashlib.sha256(raw).hexdigest())
        archive.write_bytes(b'x' * len(raw))
        output = self.root / 'private-output'
        output.mkdir()
        installer.safe_extract(private, output, os.getuid(), os.getgid())
        self.assertEqual((output / 'pwsh').read_bytes(), b'original')

    def test_links_and_traversal_are_refused_before_extraction(self):
        for members, reason in [
                ([('pwsh', 'file', b'fake'), ('link', 'symlink', b'pwsh')],
                 'archive_unsupported_member'),
                ([('../escape', 'file', b'x')], 'archive_unsafe_path')]:
            archive = self.archive(members)
            output = self.root / ('output-' + reason)
            output.mkdir()
            with self.assertRaisesRegex(installer.Refused, reason):
                installer.safe_extract(archive, output)
            self.assertEqual(list(output.iterdir()), [])

    def test_dangling_immutable_target_is_present_and_refused(self):
        target = self.root / 'powershell-7.7.0'
        target.symlink_to(self.root / 'missing')
        with self.assertRaisesRegex(installer.Refused, 'unsafe_install_root'):
            installer.immutable_target_present(target)


if __name__ == '__main__':
    unittest.main()
