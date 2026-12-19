#!/usr/bin/env python3
"""Build-only checks: a release with the loader must carry every file it fetches."""
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
VERIFIER = ROOT / 'scripts/verify-release-deb-inventory.py'
API = runpy.run_path(str(VERIFIER))
LOADER = 'get-frivane.sh'
MANIFEST = 'desktop-release.manifest.json'
REQUIRED = API['loader_assets']((ROOT / LOADER).read_text())


class LoaderAssets(unittest.TestCase):
    def check_list(self, names):
        with tempfile.TemporaryDirectory() as temporary:
            listing = Path(temporary) / 'assets.txt'
            listing.write_text(''.join(name + '\n' for name in names))
            return subprocess.run([sys.executable, '-I', '-B', str(VERIFIER), '--asset-list', str(listing)],
                                  capture_output=True, text=True, timeout=10)

    def test_required_files_come_from_the_loader(self):
        version = '0.3.55-16411'
        expected = {MANIFEST, MANIFEST + '.sig'}
        for arch in ('amd64', 'arm64'):
            expected.add(f'frivane-client_{version}_{arch}.deb')
            for system in ('ubuntu2404', 'ubuntu2604', 'debian13'):
                expected.add(f'frivane-desktop_{version}_{arch}.{system}.deb')
        for arch in ('x86_64', 'aarch64'):
            expected.update((f'frivane-client-{version}.el9.{arch}.rpm', f'frivane-desktop-{version}.el9.{arch}.rpm'))
        self.assertEqual(REQUIRED, expected)

    def test_complete_list_and_list_without_loader_are_accepted(self):
        for names in ([], ['bootstrap-install.sh'], [LOADER, *REQUIRED, 'SHA256SUMS-linux']):
            with self.subTest(names=names):
                result = self.check_list(names)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_each_missing_file_is_refused_and_named(self):
        for missing in sorted(REQUIRED):
            with self.subTest(missing=missing):
                result = self.check_list([LOADER, missing + '.bak', *(REQUIRED - {missing})])
                self.assertEqual(result.returncode, 1)
                self.assertIn(missing, result.stderr)

    def test_names_with_a_path_are_refused(self):
        result = self.check_list([LOADER, *REQUIRED, 'elsewhere/' + MANIFEST])
        self.assertEqual(result.returncode, 1)

    def test_unknown_loader_form_is_refused(self):
        text = (ROOT / LOADER).read_text()
        for changed in ('', text.replace('manifest=', 'list=', 1), text.replace('deb_arch=', 'other=')):
            with self.assertRaises(API['Refused']):
                API['loader_assets'](changed)

    def test_full_inventory_refuses_before_reading_package_manifests(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / LOADER).write_text((ROOT / LOADER).read_text())
            with self.assertRaisesRegex(API['Refused'], 'get-frivane.sh requires'):
                API['verify'](directory, 'a' * 40, Path('unused'), Path('unused'), time.monotonic() + 5)


if __name__ == '__main__':
    unittest.main()
