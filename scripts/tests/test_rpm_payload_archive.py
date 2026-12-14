#!/usr/bin/env python3
"""Узкая сборка настоящего RPM из инертных фикстур без release и root."""
import os
import platform
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class PayloadArchive(unittest.TestCase):
    def test_real_client_archive_uses_builder_stage_and_roundtrips(self):
        binary = os.environ.get('AEGIS_RPM_POLICY_BINARY')
        if not binary or not all(shutil.which(t) for t in ('rpm', 'rpmbuild', 'rpm2cpio', 'cpio')):
            self.skipTest('Нужны собранный Rust-инструмент и rpm/rpmbuild/rpm2cpio/cpio')
        binary = str(Path(binary).resolve())
        rows = [line.split('\t') for line in
                (ROOT / 'packaging/rpm/client-payload.tsv').read_text().splitlines()
                if not line.startswith('#')]
        with tempfile.TemporaryDirectory(prefix='aegis-rpm-fixture-') as name:
            work = Path(name)
            rootfs = work / 'rootfs'
            for source, relative, _ in rows:
                if source == 'rootfs':
                    p = rootfs / relative
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(f'Инертная фикстура {relative}\n')
                    p.chmod(0o500 if relative.endswith('.py') else 0o644)
            base = ['usr/local/bin/aegis-client', 'etc/default/aegis-client']
            docs = ['LICENSE-MIT', 'LICENSE-APACHE', 'NOTICE', 'THIRD-PARTY-NOTICES',
                    'third-party/h2/LICENSE', 'third-party/tungstenite/LICENSE-MIT',
                    'third-party/tungstenite/LICENSE-APACHE', 'third-party/quinn-proto/LICENSE-MIT',
                    'third-party/quinn-proto/LICENSE-APACHE', 'third-party/tomli/LICENSE']
            base += ['usr/share/doc/aegis/' + d for d in docs]
            for relative in base:
                p = rootfs / relative
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text('Инертная фикстура; не программа.\n')
                p.chmod(0o644)
            shutil.copyfile(ROOT / 'THIRD-PARTY-NOTICES', rootfs / 'usr/share/doc/aegis/THIRD-PARTY-NOTICES')
            top = work / 'rpmbuild'
            for part in ('BUILD', 'BUILDROOT', 'RPMS', 'SOURCES', 'SPECS', 'SRPMS'):
                (top / part).mkdir(parents=True)
            # Подменяется только запуск готового инструмента, не логика сборщика.
            bins = work / 'bin'
            bins.mkdir()
            cargo = bins / 'cargo'
            cargo.write_text('#!/bin/sh\n[ "$1 $2 $3 $4 $5 $6" = "run --locked -q -p aegis-rpm-policy --" ] || exit 90\nshift 6\nexec "$AEGIS_RPM_POLICY_BINARY" "$@"\n')
            cargo.chmod(0o755)
            builder = (ROOT / 'scripts/build-rpm-packages.sh').read_text()
            functions = []
            for function in ('copy_rootfs_file', 'make_source_tree', 'write_spec', 'build_package'):
                match = re.search(r'^' + function + r'\(\) \{\n.*?^\}', builder, re.M | re.S)
                self.assertIsNotNone(match, function)
                functions.append(match[0])
            script = work / 'run.sh'
            script.write_text('set -euo pipefail\numask 022\n. "$ROOT/scripts/lib/release-path-remap.sh"\n. "$ROOT/scripts/lib/release-sfu.sh"\n' + '\n'.join(functions) + '''
file_entries=$'/usr/local/bin/aegis-client\\n/etc/default/aegis-client'
build_package aegis-client 'Инертный пакет для проверки состава' /etc/default/aegis-client \\
  '' "$file_entries" ':' ':' ':' '' "$@"
''')
            env = os.environ | {'AEGIS_RPM_POLICY_BINARY': binary,
                'PATH': str(bins) + ':' + os.environ['PATH'], 'ROOT': str(ROOT),
                'ROOTFS_DIR': str(rootfs), 'TMP_DIR': str(work), 'RPM_TOPDIR': str(top),
                'VERSION': '0.0.0', 'RPM_RELEASE': '1', 'ARCH': platform.machine()}
            result = subprocess.run(['bash', str(script), *base], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr[-5000:])
            packages = list((top / 'RPMS').rglob('*.rpm'))
            self.assertEqual(len(packages), 1)
            package = str(packages[0])
            listing = subprocess.check_output(['rpm', '-qpl', package], text=True).splitlines()
            for _, _, destination in rows:
                self.assertEqual(listing.count('/' + destination), 1, destination)
            owners = subprocess.check_output(['rpm', '-qp', '--qf', '[%{FILEUSERNAME}:%{FILEGROUPNAME}\\n]', package], text=True)
            self.assertEqual(set(owners.splitlines()), {'root:root'})
            payload = work / 'extracted'
            payload.mkdir()
            cpio = subprocess.run(['rpm2cpio', package], capture_output=True, check=True)
            subprocess.run(['cpio', '-idmu', '--quiet', '--no-preserve-owner'], input=cpio.stdout,
                           cwd=payload, check=True, capture_output=True)
            subprocess.run([binary, 'verify-client', str(rootfs), str(ROOT), str(payload)], check=True)
            changed = payload / 'usr/share/aegis/install.sh'
            changed.write_text('Изменённая фикстура.\n')
            bad = subprocess.run([binary, 'verify-client', str(rootfs), str(ROOT), str(payload)], capture_output=True)
            self.assertNotEqual(bad.returncode, 0)


if __name__ == '__main__':
    unittest.main()
