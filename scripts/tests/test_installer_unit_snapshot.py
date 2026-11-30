"""Snapshot admission, package reconstruction and review fault regressions."""
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import test_installer_unit_template as fixture

SOURCE = fixture.INSTALL
PAIRS = (
    ('__AEGIS_CLIENT_RUNTIME_EVENTS_JSONL__', '/var/log/aegis-client/runtime-events.jsonl'),
    ('__AEGIS_CLIENT_CONFIG__', '/etc/aegis/client/aegis.toml'),
    ('__AEGIS_CLIENT_BIN__', '/usr/local/bin/aegis-client'),
    ('__AEGIS_CLIENT_STATE_DIR__', '/var/lib/aegis-client'),
    ('__AEGIS_CLIENT_ENV_FILE__', '/etc/default/aegis-client'),
)
# Each real installation/recovery dispatcher and each explicit role variant.
ENTRY_PATHS = tuple((role, '--profile', profile, *flag)
                    for role, profile in (('client', 'full-wide-tun'), ('client', 'socks-only'))
                    for flag in ((), ('--upgrade',), ('--reinstall',))) + (
    ('server',), ('server', '--upgrade'), ('server', '--reinstall'),
    ('client',), ('client', '--upgrade'), ('client', '--reinstall'),
    ('client', '--abort-fresh-passive'),
    ('client', '--verify-v2-boot-host', '8', '9', 'full-wide-tun'),
    ('client', '--resume-v2-upgrade'),
    ('client', '--profile', 'full-wide-tun', '--resume-enrolled-residue'),
)


def function(source, name):
    return re.search(r'^' + name + r'\(\) \{\n.*?^\}', source, re.M | re.S)[0]


def packaged(template):
    for placeholder, concrete in PAIRS:
        template = template.replace(placeholder.encode(), concrete.encode())
    return template


def package_fixture(root, template=fixture.TEMPLATE):
    package = root / 'package'
    files = {
        'bin/client': b'#!/bin/sh\nexit 0\n', 'config': b'config\n', 'env': b'env\n',
        'scripts/setup-wide-linux-redirect.sh': b'#!/bin/sh\n',
        'scripts/setup-wide-linux-tproxy.sh': b'#!/bin/sh\n',
        'scripts/lib/aegis_gateway_control.py': b'# inert helper\n',
        'helpers/lib/aegis-client-gateway-slice.conf': b'[Slice]\n',
        'helpers/lib/aegis-gateway.sysusers.conf': b'u aegis-gateway -\n',
        'unit': packaged(template),
    }
    units = ('authority', 'apply', 'optout', 'recover', 'boot-recover', 'boot-fence',
             'identity', 'sockets')
    for name in units:
        files['systemd/aegis-auto-gateway-' + name + '.service'] = b'[Service]\n'
    files['systemd/aegis-auto-gateway-identity.timer'] = b'[Timer]\n'
    files['systemd/aegisgateway.slice'] = b'[Slice]\n'
    for name, raw in files.items():
        path = package / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    (package / 'bin/client').chmod(0o755)
    (root / 'resume').mkdir()
    return {
        'AEGIS_RESUME_CLIENT_BIN': str(package / 'bin/client'),
        'AEGIS_RESUME_CONFIG_TEMPLATE': str(package / 'config'),
        'AEGIS_RESUME_SCRIPTS': str(package / 'scripts'),
        'AEGIS_RESUME_UNIT': str(package / 'unit'),
        'AEGIS_RESUME_ENV': str(package / 'env'),
        'AEGIS_RESUME_SYSTEMD': str(package / 'systemd'),
        'AEGIS_RESUME_HELPERS': str(package / 'helpers'),
        'AEGIS_RESUME_TMP': str(root / 'resume'),
    }


class UnitSnapshot(unittest.TestCase):
    source = SOURCE

    def run_shell(self, root, script, env=None, timeout=5):
        return subprocess.run(['bash', '-c', script, 'fixture', str(root)],
                              env={**os.environ, **(env or {})},
                              capture_output=True, text=True, timeout=timeout)

    def direct(self, extra=''):
        functions = '\n'.join(function(self.source, name) for name in fixture.FUNCTION_NAMES)
        return fixture.DIRECT + functions + '\n' + extra + fixture.CALL

    def test_source_replacement_after_admission_keeps_exact_unit_bytes(self):
        for online, stage in ((0, "early"), (1, "early"), (0, "late"), (1, "late")):
            with self.subTest(online=online, stage=stage), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                fixture.fixture(root)
                # The original pathname changes at the same real boundaries as
                # the review: asset lookup offline and bundle publication online.
                hook = r'''
swap_source() {
  printf 'ExecStart=/bin/false\n' > "$ROOT/replacement"
  mv "$ROOT/replacement" "$ROOT/packaging/systemd/aegis-client.service"
}
require_asset() { swap_source; [[ -f "$1" ]]; }
device_install_online_public_bundle() {
  swap_source
  printf bundle > "$ROOT/writes/bundle"
  DEVICE_ONLINE_BUNDLE=/etc/aegis/client/device-bundle
}
validate_client_unit_template
swap_source
'''
                if stage == 'late':
                    hook = hook.replace('validate_client_unit_template\nswap_source\n', '')
                script = self.direct(hook).replace('DEVICE_ONLINE=1', 'DEVICE_ONLINE=' + str(online))
                done = self.run_shell(root, script)
                self.assertEqual(done.returncode, 0, done.stderr)
                expected = ('e399a75161b65944bf8b3ea83ab48d2aac540f230dbca788c21b7d22d26697a5'
                            if online else '0e0b50a0269284fc7d3fe890c3ae204b047d3fa489b5780f841e192593e6aa72')
                self.assertEqual(hashlib.sha256((root / 'writes/unit').read_bytes()).hexdigest(), expected)
                self.assertEqual((root / 'packaging/systemd/aegis-client.service').read_bytes(),
                                 b'ExecStart=/bin/false\n')

    def entry_path(self, args, template):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture.fixture(root, template)
            environment = package_fixture(root, template)
            if '--resume-enrolled-residue' in args:
                environment.update(AEGIS_TEST_INSTALLED_CLIENT_PACKAGE_ENTRYPOINT='1',
                                   AEGIS_TEST_INSTALLED_RESIDUE_ENTRYPOINT='1')
            # Execute the real parser and early gate before any host probe.
            prefix = self.source[:self.source.index(fixture.STOP)]
            # Only abort's root prerequisite is mapped to the fixture UID.
            prefix = prefix.replace('"$SOURCE_LAYOUT" == 0 && "$EUID" == 0 &&',
                                    '"$SOURCE_LAYOUT" == 0 && "$EUID" == ' + str(os.geteuid()) + ' &&')
            (root / 'install.sh').write_text(prefix + "\nprintf 'ADMITTED\\n'\n")
            before = fixture.snapshot(root)
            done = subprocess.run(['bash', str(root / 'install.sh'), *args],
                                  env={**os.environ, **environment}, capture_output=True, text=True)
            self.assertEqual(fixture.snapshot(root), before, done.stderr)
            return done

    def test_invalid_template_all_sixteen_entry_paths_write_nothing(self):
        self.assertEqual(len(ENTRY_PATHS), 16)
        for args in ENTRY_PATHS:
            with self.subTest(args=args):
                done = self.entry_path(args, fixture.TEMPLATE + b'# changed\n')
                self.assertEqual(done.returncode, 2, done.stderr)
                self.assertIn('AEGIS_INSTALL_REFUSED phase=unit_template rc=2', done.stderr)

    def test_honest_template_all_sixteen_entry_paths_reach_checkpoint(self):
        for args in ENTRY_PATHS:
            with self.subTest(args=args):
                done = self.entry_path(args, fixture.TEMPLATE)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertIn('ADMITTED', done.stdout)

    def resume_program(self, body):
        return ('set -euo pipefail\nROOT="$1"\nTEMP_PATHS=()\nRESUME_ENROLLED_RESIDUE=1\n' +
                function(self.source, 'validate_client_unit_template') + '\n' +
                function(self.source, 'prepare_resume_install_root') + '\n' + body)

    def test_package_residue_invalid_template_creates_no_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = package_fixture(root, fixture.TEMPLATE + b'# changed\n')
            before = fixture.snapshot(root)
            script = self.resume_program('prepare_resume_install_root\n')
            done = self.run_shell(root, script, env)
            self.assertEqual(fixture.snapshot(root), before, done.stderr)
            self.assertEqual(done.returncode, 2, done.stderr)
            self.assertIn('exact unrendered client unit template', done.stderr)

    def test_package_residue_reuses_admitted_bytes_after_source_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = package_fixture(root)
            script = self.resume_program(r'''
validate_client_unit_template
rm "$AEGIS_RESUME_UNIT"
prepare_resume_install_root
printf '%s' "$ROOT"
''')
            done = self.run_shell(root, script, env)
            self.assertEqual(done.returncode, 0, done.stderr)
            rebuilt = Path(done.stdout) / 'packaging/systemd/aegis-client.service'
            self.assertEqual(rebuilt.read_bytes(), fixture.TEMPLATE)

    def test_fallback_shasum_admits_honest_sha256(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture.fixture(root)
            # A shell function hides only sha256sum from command -v. The
            # hasher still runs its real executable with the requested mode.
            script = ('set -euo pipefail\nROOT="$1"\n' +
                      function(self.source, 'validate_client_unit_template') + r'''
command() {
  if [[ "$*" == '-v sha256sum' ]]; then return 1; fi
  builtin command "$@"
}
validate_client_unit_template
''')
            done = self.run_shell(root, script)
            self.assertEqual(done.returncode, 0, done.stderr)

    def test_fifo_refuses_without_opening(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture.fixture(root)
            unit = root / 'packaging/systemd/aegis-client.service'
            unit.unlink()
            os.mkfifo(unit)
            before = fixture.snapshot(root)
            try:
                done = self.run_shell(root, self.direct(), timeout=1)
            except subprocess.TimeoutExpired:
                self.fail('template admission opened the FIFO')
            self.assertEqual(done.returncode, 2, done.stderr)
            self.assertIn('phase=unit_template rc=2', done.stderr)
            self.assertEqual(fixture.snapshot(root), before)

    def test_hasher_failure_with_correct_stdout_refuses_before_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture.fixture(root)
            before = fixture.snapshot(root)
            digest = hashlib.sha256(fixture.TEMPLATE).hexdigest()
            extra = '\nsha256sum() { cat >/dev/null; printf "%s  -\\n" ' + digest + '; return 1; }\n'
            done = self.run_shell(root, self.direct(extra))
            self.assertEqual(fixture.snapshot(root), before, done.stderr)
            self.assertEqual(done.returncode, 2, done.stderr)
            self.assertIn('phase=unit_template rc=2', done.stderr)


class ReviewFaults(unittest.TestCase):
    def test_three_previous_faults_are_detected(self):
        cases = (
            ('test_fallback_shasum_admits_honest_sha256',
             'shasum -a 256', 'shasum -a 1'),
            ('test_fifo_refuses_without_opening',
             '[[ -f "$template" && ! -L "$template" ]]', '[[ -e "$template" && ! -L "$template" ]]'),
            ('test_hasher_failure_with_correct_stdout_refuses_before_write',
             ')" || actual=\'\'', ')" || true'),
        )
        validator = function(SOURCE, 'validate_client_unit_template')
        for method, old, new in cases:
            with self.subTest(method=method):
                count = validator.count(old)
                self.assertGreater(count, 0)
                # Change only the primary hasher's error handling in case 3.
                changed = SOURCE.replace(validator, validator.replace(old, new, 1), 1)
                case = UnitSnapshot(method)
                case.source = changed
                result = unittest.TextTestRunner(stream=io.StringIO()).run(unittest.TestSuite([case]))
                self.assertFalse(result.errors, result.errors)
                self.assertEqual(len(result.failures), 1, 'review fault escaped its behavioral test')


if __name__ == '__main__':
    unittest.main()
