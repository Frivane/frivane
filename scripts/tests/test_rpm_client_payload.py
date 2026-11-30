#!/usr/bin/env python3
"""Контракт списка RPM с действующим составом DEB. Сборку не заменяет."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def roster(text, name):
    match = re.search(r'^' + name + r'=\(\n(.*?)^\)', text, re.M | re.S)
    if match is None:
        raise AssertionError(f'Не найден массив {name}')
    return re.findall(r'"([^"\n]+)"', match[1])


class ClientPayload(unittest.TestCase):
    def rows(self):
        return [line.split('\t') for line in
                (ROOT / 'packaging/rpm/client-payload.tsv').read_text().splitlines()
                if not line.startswith('#')]

    def test_existing_deb_layer_has_exact_rpm_mapping(self):
        text = (ROOT / 'scripts/build-split-deb-packages.sh').read_text()
        expected = {('rootfs', p, p) for p in
                    roster(text, 'CLIENT_PROTECTED_HELPER_PATHS') +
                    roster(text, 'CLIENT_AUTO_UNIT_PATHS') +
                    ['usr/local/lib/aegis/helpers/lib/aegis-gateway.sysusers.conf']}
        expected.add(('repo', 'install.sh', 'usr/share/aegis/install.sh'))
        for p in roster(text, 'CLIENT_INSTALLER_TOML_PATHS'):
            expected.add(('repo', 'scripts/lib/' + p, 'usr/share/aegis/scripts/lib/' + p))
        for p in roster(text, 'CLIENT_AUTO_UNIT_PATHS'):
            expected.add(('rootfs', p, 'usr/share/aegis/package-payload/' + p))
        self.assertEqual({tuple(row) for row in self.rows()}, expected)
        self.assertEqual(len(self.rows()), len(expected))

    def test_no_new_runtime_python_source(self):
        # Разрешены лишь уже существующие источники в базовом комплекте.
        builder = (ROOT / 'scripts/build-package-root.sh').read_text()
        shipped = set(roster(builder, 'HELPER_SCRIPTS') + roster(builder, 'WIDE_HELPER_SCRIPTS'))
        for source, relative, _ in self.rows():
            if relative.endswith('.py'):
                original = relative.removeprefix('usr/local/lib/aegis/helpers/').removeprefix('scripts/')
                self.assertIn(original, shipped, (source, relative))
                self.assertTrue((ROOT / 'scripts' / original).is_file())

    def test_builder_stages_and_verifies_final_extracted_payload(self):
        builder = (ROOT / 'scripts/build-rpm-packages.sh').read_text()
        self.assertIn('stage-client "${ROOTFS_DIR}" "${ROOT}" "${source_root}"', builder)
        self.assertIn('verify-client "${ROOTFS_DIR}" "${ROOT}" "${RPM_VERIFY_ROOT}"', builder)
        self.assertLess(builder.index('verify-client '), builder.index('STAGED_SET="$(mktemp'))

    def spec_template(self):
        builder = (ROOT / 'scripts/build-rpm-packages.sh').read_text()
        match = re.search(r'^  cat > "\$\{spec_path\}" <<EOF\n.*?^EOF\n', builder, re.M | re.S)
        self.assertIsNotNone(match)
        return match[0]

    def test_spec_forbids_every_post_install_step(self):
        header = self.spec_template().split('%description')[0]
        self.assertIn('\n%global __strip /bin/true\n', header)
        self.assertIn('\n%global __os_install_post %{nil}\n', header)
        self.assertIn('\n%global _build_id_links none\n', header)

    @unittest.skipUnless(shutil.which('rpmbuild') and shutil.which('rpm2cpio') and shutil.which('cpio'),
                         'rpmbuild недоступен')
    def test_build_host_step_leaves_payload_bytes_and_modes(self):
        # Узел сборки с шагом, который, как brp-mangle-shebangs, меняет шебанг и биты.
        with tempfile.TemporaryDirectory() as name:
            top = Path(name)
            for part in ('SPECS', 'SOURCES', 'BUILD', 'RPMS', 'BUILDROOT', 'out', 'root/usr/share/aegis'):
                (top / part).mkdir(parents=True)
            script = top / 'root/usr/share/aegis/run.sh'
            data = b'#!/usr/bin/env bash\nexit 0\n'
            script.write_bytes(data)
            script.chmod(0o500)
            subprocess.run(['tar', '-C', name, '-czf', top / 'SOURCES/s.tar.gz', 'root'], check=True)
            step = top / 'step.sh'
            step.write_text('#!/bin/sh\ncd "$RPM_BUILD_ROOT" && for f in usr/share/aegis/*; do\n'
                            'chmod u+w "$f"; sed -i 1s,/usr/bin/env.bash,/usr/bin/bash, "$f"; chmod 0644 "$f"; done\n')
            step.chmod(0o755)
            shell = ('set -eu\nspec_path="$1/SPECS/aegis-test.spec" VERSION=0.0.1 RPM_RELEASE=1 ARCH=noarch package_name=aegis-test\n'
                     'summary=test license_expression=MIT source_name=s.tar.gz source_root=root config_path=\n'
                     'dir_entries= file_entries=/usr/share/aegis/run.sh project_license_entries= pre_block=\n'
                     'post_script=true preun_script=true postun_script=true\n' + self.spec_template() +
                     'grep -v "^%config" "$spec_path" > "$spec_path.new"; mv "$spec_path.new" "$spec_path"\n')
            subprocess.run(['bash', '-c', shell, 'bash', name], check=True)
            done = subprocess.run(['rpmbuild', '--define', '_topdir ' + name, '--define',
                                   '__os_install_post ' + str(step), '-bb', top / 'SPECS/aegis-test.spec'],
                                  capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr[-2000:])
            package, = (top / 'RPMS').rglob('*.rpm')
            subprocess.run(['bash', '-c', 'set -o pipefail; rpm2cpio "$1" | cpio -idm --quiet', 'bash', package],
                           cwd=top / 'out', check=True)
            built = top / 'out/usr/share/aegis/run.sh'
            self.assertEqual(built.read_bytes(), data)
            self.assertEqual(built.stat().st_mode & 0o7777, 0o500)


if __name__ == '__main__':
    unittest.main()
