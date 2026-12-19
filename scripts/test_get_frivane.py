#!/usr/bin/env python3
"""Loader control tests with inert managers/transport; never installs or signs.

Positive orchestration uses a labelled verifier stub. Separate negatives invoke
real OpenSSL and the production pin. No private keys or signatures are made.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'get-frivane.sh').read_text()


class Loader(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='desktop-loader-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.mirror = self.root / 'mirror'
        self.mirror.mkdir()
        self.calls = self.root / 'calls'
        self.os = self.root / 'os-release'
        # Only execution boundaries are changed for this unprivileged fixture.
        self.script = SOURCE.replace('[[ ${EUID} == 0 ]] || fail \'Run with sudo bash.\'', ': # root boundary is inert in this fixture')
        self.script = self.script.replace('PATH=/usr/sbin:/usr/bin:/sbin:/bin', f'PATH={self.bin}:/usr/bin:/bin')
        self.script = self.script.replace('done < /etc/os-release', f'done < {self.os}')
        self.cert = self.root / 'device.pem'
        self.script = self.script.replace('/var/lib/aegis-identity/client/device.pem', str(self.cert))
        self.stub('runuser', 'echo join >> "$FIXTURE_CALLS"')
        self.stub('uname', 'printf "%s\\n" "${FIXTURE_ARCH}"')
        self.stub('curl', '''while [[ $# -gt 0 ]]; do
  if [[ $1 == -o ]]; then destination=$2; shift 2; else url=$1; shift; fi
done
cp -- "${url#file://}" "$destination"''')
        self.stub('apt-get', 'printf "apt %s\\n" "$*" >> "$FIXTURE_CALLS"')
        self.stub('dnf', 'printf "dnf %s\\n" "$*" >> "$FIXTURE_CALLS"')
        real_ssl = shutil.which('openssl')
        real_jq = shutil.which('jq')
        hash_args = ('shasum', '-a', '256') if sys.platform == 'darwin' else ('sha256sum',)
        real_hash = shutil.which(hash_args[0])
        if not all((real_ssl, real_jq, real_hash)):
            self.fail('OpenSSL, jq and a SHA-256 tool required for this contract')
        (self.bin / 'jq').symlink_to(real_jq)
        self.stub('sha256sum', f'exec {shlex.join([real_hash, *hash_args[1:]])} "$@"')
        self.stub('openssl', f'''if [[ $1 == pkeyutl ]]; then
  [[ $FIXTURE_SIGNATURE == accepted ]] || exit 1
  exit 0
fi
exec {real_ssl} "$@"''')

    def stub(self, name, body):
        p = self.bin / name
        p.write_text('#!/bin/bash\nset -euo pipefail\n' + body + '\n')
        p.chmod(0o755)

    def prepare(self, distro, arch, version=None):
        ids = {'ubuntu2404': ('ubuntu', '24.04'), 'ubuntu2604': ('ubuntu', '26.04'),
               'debian13': ('debian', '13'), 'almalinux98': ('almalinux', '9.8')}
        osid, version = ids[distro][0], version or ids[distro][1]
        self.os.write_text(f'ID="{osid}"\nVERSION_ID="{version}"\n')
        deb_arch = 'amd64' if arch == 'x86_64' else 'arm64'
        if distro == 'almalinux98':
            names = [f'frivane-client-0.3.55-16411.el9.{arch}.rpm', f'frivane-desktop-0.3.55-16411.el9.{arch}.rpm']
        else:
            names = [f'frivane-client_0.3.55-16411_{deb_arch}.deb', f'frivane-desktop_0.3.55-16411_{deb_arch}.{distro}.deb']
        artifacts = []
        for name in names:
            data = b'inert package fixture\n'
            (self.mirror / name).write_bytes(data)
            artifacts.append({'file': name, 'sha256': hashlib.sha256(data).hexdigest()})
        now = int(time.time())
        self.manifest = {'schema': 'aegis_desktop_release_manifest_v1', 'version': '0.3.55', 'tag': 'v0.3.55',
                         'sequence': 1, 'issued_at_unix': now - 60, 'expires_at_unix': now + 3600,
                         'packages': [{'distro': distro, 'arch': arch, 'client': artifacts[0], 'desktop': artifacts[1]}]}
        self.names = names
        self.arch = arch
        self.write_manifest()
        (self.mirror / 'desktop-release.manifest.json.sig').write_bytes(b'not a real signature'.ljust(64, b'.'))

    def write_manifest(self):
        (self.mirror / 'desktop-release.manifest.json').write_text(json.dumps(self.manifest))

    def run_loader(self, signature='accepted', graphical=False):
        env = dict(os.environ, FIXTURE_ARCH=self.arch, FIXTURE_CALLS=str(self.calls), FIXTURE_SIGNATURE=signature)
        for name in ['DISPLAY', 'WAYLAND_DISPLAY', 'SUDO_UID', 'SUDO_USER']:
            env.pop(name, None)
        if graphical:
            env.update(SUDO_UID='1000', SUDO_USER='desktop', DISPLAY=':0')
        return subprocess.run(['bash', '-c', self.script, 'get-frivane.sh', '--source', self.mirror.as_uri()],
                              capture_output=True, text=True, env=env, timeout=20)

    def test_enrolled_update_skips_both_join_paths_only_after_success(self):
        for distro in ('ubuntu2404', 'ubuntu2604', 'debian13', 'almalinux98'):
            self.prepare(distro, 'x86_64')
            self.cert.write_text('fixture certificate')
            for graphical in (True, False):
                self.calls.unlink(missing_ok=True)
                result = self.run_loader(graphical=graphical)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), 'Updated to 0.3.55')
                self.assertIn('install', self.calls.read_text())
                self.assertNotIn('join', self.calls.read_text())
        self.stub('dnf', 'exit 1')
        result = self.run_loader()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('Updated', result.stdout)

    def test_empty_certificate_does_not_skip_graphical_join(self):
        self.prepare('debian13', 'x86_64')
        self.cert.touch()
        result = self.run_loader(graphical=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('join', self.calls.read_text())

    def test_all_platform_pairs_use_native_local_manager_without_secret_arguments(self):
        for distro in ['ubuntu2404', 'ubuntu2604', 'debian13', 'almalinux98']:
            for arch in ['x86_64', 'aarch64']:
                with self.subTest(distro=distro, arch=arch):
                    self.calls.unlink(missing_ok=True)
                    self.prepare(distro, arch)
                    result = self.run_loader()
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn('Next command: frivane-desktop --no-gui join', result.stdout)
                    calls = self.calls.read_text().splitlines()
                    if distro == 'almalinux98':
                        self.assertEqual(len(calls), 1)
                        self.assertTrue(calls[0].startswith('dnf '))
                    else:
                        # Fresh lists first, even with every prerequisite present.
                        self.assertEqual(calls[0], 'apt update')
                        self.assertEqual(len(calls), 2)
                        self.assertTrue(calls[1].startswith('apt '))
                    for name in self.names:
                        self.assertIn(name, calls[-1])
                    self.assertNotIn('invitation', calls[-1])

    def test_apt_lists_are_refreshed_before_the_package_install(self):
        # 0.3.52: a fresh Ubuntu 24.04 cloud image had every tool, so the
        # loader skipped apt-get update and the install hit 404 on old lists.
        self.prepare('ubuntu2404', 'x86_64')
        result = self.run_loader()
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls.read_text().splitlines()
        self.assertEqual(calls[0], 'apt update')
        self.assertIn('install -y --', calls[-1])

    def test_failed_apt_update_stops_before_the_package_install(self):
        self.prepare('debian13', 'x86_64')
        self.stub('apt-get', 'printf "apt %s\\n" "$*" >> "$FIXTURE_CALLS"; [[ $1 != update ]]')
        result = self.run_loader()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('apt-get update failed', result.stderr)
        self.assertEqual(self.calls.read_text().splitlines(), ['apt update'])

    def test_missing_prerequisite_refreshes_lists_once(self):
        self.prepare('ubuntu2604', 'x86_64')
        probe = 'command -v "$tool" >/dev/null || missing=1'
        self.assertEqual(self.script.count(probe), 1)
        self.script = self.script.replace(probe, 'command -v "$tool" >/dev/null && [[ $tool != jq ]] || missing=1')
        result = self.run_loader()
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls.read_text().splitlines()
        self.assertEqual(calls[0], 'apt update')
        self.assertIn(' jq ', calls[1] + ' ')
        self.assertEqual(calls.count('apt update'), 1)
        self.assertEqual(len(calls), 3)

    def test_almalinux_later_minor_installs_and_says_join_is_not_reviewed(self):
        for version in ['9.9', '9.10']:
            with self.subTest(version=version):
                self.calls.unlink(missing_ok=True)
                self.prepare('almalinux98', 'x86_64', version)
                result = self.run_loader()
                self.assertEqual(result.returncode, 0, result.stderr)
                calls = self.calls.read_text().splitlines()
                self.assertEqual(len(calls), 1)
                self.assertTrue(calls[0].startswith('dnf -y install -- '))
                self.assertIn('reviewed for 9.8 only; this system is ' + version, result.stdout)
                self.assertIn('Enrolled SOCKS-only device', result.stdout)
                self.assertNotIn('enroll-local', result.stdout)
                self.assertNotIn('Next command', result.stdout)

    def test_almalinux_older_or_other_major_refuses_before_fetch(self):
        for version in ['9.7', '9.0', '9', '10.0', '9.x', '8.10']:
            with self.subTest(version=version):
                self.calls.unlink(missing_ok=True)
                self.prepare('almalinux98', 'x86_64', version)
                result = self.run_loader()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('AlmaLinux 9.8 or a later 9.x', result.stderr)
                self.assertFalse(self.calls.exists())

    def test_bad_signature_hash_expiry_and_duplicate_platform_refuse_before_manager(self):
        self.prepare('ubuntu2604', 'x86_64')
        self.assertNotEqual(self.run_loader('refused').returncode, 0)
        self.assertFalse(self.calls.exists())
        (self.mirror / self.names[0]).write_bytes(b'tampered')
        self.assertNotEqual(self.run_loader().returncode, 0)
        self.assertFalse(self.calls.exists())
        self.prepare('ubuntu2604', 'x86_64')
        self.manifest['expires_at_unix'] = 1
        self.write_manifest()
        self.assertNotEqual(self.run_loader().returncode, 0)
        self.assertFalse(self.calls.exists())
        self.prepare('ubuntu2604', 'x86_64')
        self.manifest['packages'] *= 2
        self.write_manifest()
        self.assertNotEqual(self.run_loader().returncode, 0)
        self.assertFalse(self.calls.exists())

    def test_unsupported_distribution_and_architecture_refuse_before_fetch(self):
        self.prepare('debian13', 'x86_64')
        self.os.write_text('ID=debian\nVERSION_ID=12\n')
        self.assertNotEqual(self.run_loader().returncode, 0)
        self.prepare('debian13', 'i686')
        self.assertNotEqual(self.run_loader().returncode, 0)
        self.assertFalse(self.calls.exists())

    def test_real_openssl_refuses_invalid_signature_with_the_embedded_pin(self):
        gate = re.search(r'^verify_manifest_signature\(\) \{\n.*?^\}$', SOURCE, re.M | re.S)[0]
        anchor = re.search(r'AEGIS_MANIFEST_PINNED_PUBKEY="(.*?)"', SOURCE, re.S)[1]
        manifest, sig = self.root / 'manifest', self.root / 'sig'
        manifest.write_bytes(b'{"version":"tampered"}')
        sig.write_bytes(b'\0' * 64)
        script = 'set -u\nAEGIS_MANIFEST_PINNED_PUBKEY="$1"\n' + gate + '\nverify_manifest_signature "$2" "$3"\n'
        result = subprocess.run(['bash', '-c', script, 'verify', anchor, str(manifest), str(sig)],
                                capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
