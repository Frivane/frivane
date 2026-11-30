#!/usr/bin/env python3
"""Synthetic musl COPYRIGHT fixtures only; no toolchain or Cargo execution."""
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('musl_legal', ROOT / 'scripts/lib/musl_legal.py')
LEGAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LEGAL)


class MuslLegal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir()))
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.source = self.base / 'COPYRIGHT'
        self.data = b'synthetic musl source COPYRIGHT fixture; no real license claim\n'
        self.source.write_bytes(self.data)
        self.sha = hashlib.sha256(self.data).hexdigest()

    def test_notice_and_exact_copyright_are_staged(self):
        files = LEGAL.inputs(ROOT, self.source, self.sha)
        output = self.base / 'output'
        LEGAL.stage(output, files)
        self.assertEqual((output / 'COPYRIGHT').read_bytes(), self.data)
        for name in LEGAL.PROJECT:
            self.assertEqual((output / name).read_bytes(), (ROOT / name).read_bytes())
            self.assertEqual((output / name).stat().st_mode & 0o777, 0o644)

    def test_unpinned_missing_changed_and_linked_inputs_refuse(self):
        for digest in ('', '0' * 64):
            with self.assertRaises(ValueError): LEGAL.inputs(ROOT, self.source, digest)
        self.source.unlink()
        with self.assertRaises(OSError): LEGAL.inputs(ROOT, self.source, self.sha)
        target = self.base / 'target'
        target.write_bytes(self.data)
        self.source.symlink_to(target)
        with self.assertRaises(OSError): LEGAL.inputs(ROOT, self.source, self.sha)

    def test_destination_alias_does_not_overwrite_victim(self):
        files = LEGAL.inputs(ROOT, self.source, self.sha)
        output = self.base / 'output'
        output.mkdir()
        victim = self.base / 'victim'
        victim.write_bytes(b'keep sentinel')
        (output / 'COPYRIGHT').symlink_to(victim)
        with self.assertRaises(ValueError): LEGAL.stage(output, files)
        self.assertEqual(victim.read_bytes(), b'keep sentinel')

    def test_actual_builder_refuses_before_any_toolchain_without_notice(self):
        output = self.base / 'never-created'
        env = {**os.environ, 'AEGIS_MUSL_COPYRIGHT': str(self.base / 'missing'), 'AEGIS_MUSL_COPYRIGHT_SHA256': self.sha}
        result = subprocess.run(['bash', str(ROOT / 'scripts/build-musl-release.sh'), str(output)], env=env,
                                capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'musl legal inputs/output rejected', result.stdout)
        self.assertFalse(output.exists())

    def test_cli_stages_reviewed_rust_and_separate_cross_toolchain_texts(self):
        output = self.base / 'staged'
        base = [sys.executable, '-I', '-B', str(ROOT / 'scripts/lib/musl_legal.py'),
                '--root', str(ROOT), '--output', str(output),
                '--copyright', str(ROOT / 'packaging/licenses/musl/COPYRIGHT'),
                '--copyright-sha256', 'f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af',
                '--toolchain-copyright', str(self.source)]
        bad = subprocess.run(base + ['--toolchain-copyright-sha256', ''], capture_output=True)
        self.assertNotEqual(bad.returncode, 0)
        self.assertFalse(output.exists())
        ok = subprocess.run(base + ['--toolchain-copyright-sha256', self.sha], capture_output=True)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertEqual((output / 'COPYRIGHT').read_bytes(), (ROOT / 'packaging/licenses/musl/COPYRIGHT').read_bytes())
        self.assertEqual((output / 'COPYRIGHT-MUSL-TOOLCHAIN').read_bytes(), self.data)
        self.assertEqual((output / 'THIRD-PARTY-NOTICES').read_bytes(), (ROOT / 'THIRD-PARTY-NOTICES').read_bytes())


if __name__ == '__main__': unittest.main()
