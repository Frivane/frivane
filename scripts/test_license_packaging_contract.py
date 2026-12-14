#!/usr/bin/env python3
"""Inert legal packaging contracts; never cargo, root, SSH or native signing."""
import ast
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


class LicensePackaging(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir()))
        self.addCleanup(self.tmp.cleanup)
        self.stage = Path(self.tmp.name)

    def test_macos_actual_archive_legal_copy_loop(self):
        source = (ROOT / 'scripts/build-macos-client-tarball.sh').read_text()
        loop = re.search(r'^for project_license in .+?^done$', source, re.M | re.S).group()
        bundle = self.stage / 'bundle'
        bundle.mkdir()
        result = subprocess.run(['bash', '-c', 'set -eu\n' + loop],
            env={**os.environ, 'ROOT': str(ROOT), 'BUNDLE_DIR': str(bundle)},
            capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0)
        self.assertTrue((bundle / 'THIRD-PARTY-NOTICES').is_file())
        self.assertEqual((bundle / 'THIRD-PARTY-NOTICES').read_bytes(), (ROOT / 'THIRD-PARTY-NOTICES').read_bytes())

    def test_deb_actual_shared_legal_staging_prefix(self):
        source = (ROOT / 'scripts/build-split-deb-packages.sh').read_text()
        prefix = source.split('build_package() {\n', 1)[1].split('  if [[ "${package_name}" == "aegis-client" ]]; then', 1)[0]
        legal = self.stage / 'rootfs/usr/share/doc/aegis'
        legal.mkdir(parents=True)
        for name in ('LICENSE-MIT', 'LICENSE-APACHE', 'NOTICE', 'THIRD-PARTY-NOTICES'):
            (legal / name).write_bytes((ROOT / name).read_bytes())
        copier = '''copy_rootfs_file() {
          local dest="${2}/${3:-$1}"
          mkdir -p "$(dirname "$dest")"
          cp "${ROOTFS_DIR}/$1" "$dest"
        }
'''
        for package in ('aegis-server', 'aegis-client'):
            body = 'set -eu\n. "$ROOT/scripts/lib/release-sfu.sh"\n' + copier + 'build_package() {\n' + prefix + '\n}\n'
            body += 'build_package ' + package + ' fixture ' + ' '.join(
                shlex.quote('usr/share/doc/aegis/' + n) for n in ('LICENSE-MIT', 'LICENSE-APACHE', 'NOTICE', 'THIRD-PARTY-NOTICES'))
            result = subprocess.run(['bash', '-c', body], env={**os.environ, 'ROOT': str(ROOT),
                'TMP_DIR': str(self.stage), 'ROOTFS_DIR': str(self.stage / 'rootfs')}, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0)
            copyright_file = self.stage / (package + '-stage') / 'usr/share/doc' / package / 'copyright'
            self.assertTrue(copyright_file.is_file())
            text = copyright_file.read_text()
            self.assertTrue(text.startswith('Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/'))
            self.assertIn('THIRD-PARTY-NOTICES', text)
            self.assertIn('License: MIT', text)

    def test_rpm_actual_spec_has_dependency_license_expression(self):
        source = (ROOT / 'scripts/build-rpm-packages.sh').read_text()
        function = source.split('write_spec() {\n', 1)[1].split('\n}\n', 1)[0]
        spec = self.stage / 'test.spec'
        legal = self.stage / 'rootfs/usr/share/doc/aegis'
        legal.mkdir(parents=True)
        (legal / 'THIRD-PARTY-NOTICES').write_bytes((ROOT / 'THIRD-PARTY-NOTICES').read_bytes())
        body = 'set -eu\n. "$ROOT/scripts/lib/release-sfu.sh"\nwrite_spec() {\n' + function + '\n}\n'
        body += 'write_spec ' + shlex.quote(str(spec)) + ' aegis-server fixture src.tgz src /etc/aegis "" "" "" "" ""'
        result = subprocess.run(['bash', '-c', body], env={**os.environ, 'ROOT': str(ROOT),
            'ROOTFS_DIR': str(self.stage / 'rootfs'), 'VERSION': '0.0.0', 'RPM_RELEASE': '1', 'ARCH': 'x86_64'}, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0)
        line = next(l for l in spec.read_text().splitlines() if l.startswith('License:'))
        self.assertIn('ISC', line)
        self.assertIn('BSD-3-Clause', line)
        self.assertIn('AND', line)

    def test_windows_new_schema_carries_notices_without_reinterpreting_legacy(self):
        source = (ROOT / 'tools/windows/aegis-winctl/src/package.rs').read_text()
        block = source.split('const PROJECT_LICENSE_FILES', 1)[1].split('];', 1)[0]
        self.assertIn('"THIRD-PARTY-NOTICES"', block)
        self.assertIn('LEGACY_PROJECT_LICENSE_FILES', source)
        tests = (ROOT / 'tools/windows/aegis-winctl/src/package/tests.rs').read_text()
        self.assertIn('third_party_notices_are_required_by_new_kit_schemas', tests)

    def test_own_server_legal_bytes_remain_in_signed_installer(self):
        source = (ROOT / 'aegis-provision/installer/install-own-server.py').read_text()
        self.assertNotIn('def install_legal_notices(', source)
        self.assertNotIn('OWN_LEGAL_ZLIB_B64 =', source)
        self.assertEqual(source.count('run([str(BIN), "publish-legal-notices"], timeout=30)'), 2)
        runtime = (ROOT / 'aegis-server/src/legal_notices/mod.rs').read_text()
        for name in ('LICENSE-MIT', 'LICENSE-APACHE', 'NOTICE', 'THIRD-PARTY-NOTICES'):
            self.assertIn('include_bytes!("../../../' + name + '")', runtime)
        package = (ROOT / 'aegis-provision/src/package.rs').read_text()
        self.assertIn('b"AEGISOWN1\\n"', package)
        self.assertIn('Sha256::digest(server)', package)

    def test_attribution_index_and_geneva_links(self):
        notice = (ROOT / 'NOTICE').read_text()
        self.assertIn('Geneva', notice)
        self.assertIn('Copyright (c) 2020, University of Maryland College Park', notice)
        self.assertIn('tomli 2.3.1', notice)
        for file in ('aegis-geneva/src/lib.rs', 'README.md'):
            text = (ROOT / file).read_text()
            self.assertIn('Kkevsterrr/geneva', text)
            self.assertIn('BSD-3-Clause', text)


    def test_new_metadata_helper_is_hash_bound_by_existing_packaging_sources(self):
        expected = hashlib.sha256((ROOT / 'scripts/lib/package-license-metadata.py').read_bytes()).hexdigest()
        bodies = []
        for name in ('build-package-root.sh', 'build-split-deb-packages.sh', 'build-rpm-packages.sh'):
            source = (ROOT / 'scripts' / name).read_text()
            self.assertIn(expected, source)
            body = source.split("<<'PY_LICENSE_HELPER'\n", 1)[1].split('\nPY_LICENSE_HELPER', 1)[0]
            bodies.append(body)
        self.assertEqual(bodies, [bodies[0]] * 3)
        evil = self.stage / 'unreviewed.py'
        evil.write_text('print("UNREVIEWED_EXECUTION_CANARY")\n')
        result = subprocess.run([sys.executable, '-I', '-B', '-', str(evil), expected, '--help'],
                                input=bodies[0].encode(), capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b'UNREVIEWED_EXECUTION_CANARY', result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
