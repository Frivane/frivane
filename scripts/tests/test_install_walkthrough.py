#!/usr/bin/env python3
"""Rootless regressions for the direct Linux installation walkthrough."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / 'install.sh').read_text()
SPEC = importlib.util.spec_from_file_location('walkthrough_coordinator', ROOT / 'scripts/lib/aegis_installer_auto_v2.py')
COORD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COORD)


def function(name):
    return re.search(r'^' + name + r'\(\) \{\n.*?^\}', SOURCE, re.M | re.S)[0]


class Walkthrough(unittest.TestCase):
    def test_p3_disable_failure_still_attempts_stop(self):
        body = function('device_full_wide_arm_failure')
        stubs = '''systemctl() {
  if [[ "$1" == disable ]]; then return 1; fi
  fallback="$*"
}
'''
        # Stop output is intentionally suppressed by the real handler. A shell
        # variable proves the call without making it visible to the user.
        done = subprocess.run(['bash', '-c', stubs + body +
            '\ndevice_full_wide_arm_failure /unexpected /unexpected; printf "%s" "$fallback"'],
            capture_output=True, text=True)
        self.assertEqual(done.stdout, 'stop aegis-client.service')

    def test_p3_every_device_failure_stops_and_disables_without_releasing_guard(self):
        body = function('device_full_wide_arm_failure')
        for guard, state in (('/unexpected/helper', '/unexpected/state'),
                             ('/usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh', '/unexpected/state'),
                             ('/usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh',
                              '/var/lib/aegis-install/client/device-guard.conf')):
            with self.subTest(guard=guard, state=state):
                body_fixture = body.replace('/usr/bin/systemd-run', 'fixture_systemd_run')
                stubs = '''enabled=enabled; active=active
systemctl() {
  printf 'systemctl %s\n' "$*"
  case "$1" in
    stop) active=inactive;;
    disable) [[ "$2" == --now ]] || return 91; enabled=disabled; active=inactive;;
  esac
}
fixture_systemd_run() { printf 'guard %s\n' "$*"; }
'''
                done = subprocess.run(['bash', '-c', stubs + body_fixture +
                    '\ndevice_full_wide_arm_failure "$1" "$2"; rc=$?\n'
                    'printf "state=%s/%s rc=%s\\n" "$active" "$enabled" "$rc"',
                    'fixture', guard, state], capture_output=True, text=True)
                self.assertIn('state=inactive/disabled rc=1', done.stdout)
                self.assertNotRegex(done.stdout, r'guard .* (recover|release|teardown)')

    def test_p2_documented_full_wide_recovery_reuses_ready_identity_without_redeem(self):
        guide = (ROOT / 'docs/users/linux/install.md').read_text()
        self.assertTrue('client --reinstall --bundle /root/aegis-access/public-bundle --device-id DEVICE_ID --profile full-wide-tun' in guide,
                        'missing exact full-wide identity-preserving recovery command')
        body = function('prepare_device_bundle')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / 'config'; config.mkdir()
            (config / 'aegis.toml').write_text('existing, retained config')
            identity = root / 'identity'; identity.mkdir()
            (identity / 'bundle-profile.sha256').write_text('bound-profile')
            (identity / 'device.key').write_text('synthetic-key')
            body = body.replace('${EUID} -eq 0', '${EUID} -eq ' + str(os.getuid()))
            for old, new in (('/etc/aegis/client', str(config)),
                             ('/var/lib/aegis-client', str(root / 'runtime'))):
                body = body.replace(old, new)
            stubs = '''DEVICE_ID=fixture; DEVICE_IDENTITY_DIR="$1/identity"; BUNDLE_PATH="$1/public"
DEVICE_CERTIFICATE=; BUNDLE_INSECURE=0; FORCE=0
PREFIX=/usr/local; SYSTEMD_DIR=/etc/systemd/system; ENV_DIR=/etc/default
device_absolute_path() { printf '%s' "$1"; }
device_service_identity_path() { :; }
resolve_device_bundle_policy() { DEVICE_PRODUCT_MODE=full-wide-tun; DEVICE_ONLINE=1; DEVICE_BUNDLE_SCHEMA=aegis_device_bundle_v3; }
device_relay_geneva_absent() { :; }
device_relay_geneva_preflight() { :; }
detect_os_kind() { echo linux; }
device_online_identity_path() { :; }
device_preflight_online_public_bundle() { :; }
device_assess_full_wide_host() { echo assessment >&2; }
device_recover_online_local() { echo local-ready >&2; echo ready; }
PREFLIGHT_CLIENT_BINARY=unexpected_cli
unexpected_cli() { echo "unexpected-cli $*" >&2; return 99; }
'''
            for choice, expected in (('upgrade', 1), ('reinstall', 0)):
                with self.subTest(choice=choice):
                    done = subprocess.run(['bash', '-c', stubs + body +
                        '\nprepare_device_bundle "$1/config" "$1/runtime" "$2"',
                        'fixture', str(root), choice], capture_output=True, text=True)
                    self.assertEqual(done.returncode, expected, done.stderr)
                    self.assertNotIn('unexpected-cli', done.stderr)
                    self.assertEqual('local-ready' in done.stderr, choice == 'reinstall')
                    self.assertEqual((identity / 'device.key').read_text(), 'synthetic-key')
                    self.assertEqual((config / 'aegis.toml').read_text(), 'existing, retained config')


class EnrolledSocksRemoval(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.calls = []
        self.tables = b''
        self.preflight_fails = False
        self.metadata = self.root / 'var/lib/aegis-install/client'
        self.metadata.mkdir(parents=True)
        (self.metadata / 'wide-profile.json').write_text(json.dumps({'product_mode': 'socks-only'}))
        (self.metadata / 'operator-mode.json').write_text(json.dumps({'operator_mode': 'client-socks'}))
        (self.metadata / 'install-manifest.json').write_text(json.dumps({
            'schema': 'aegis_install_manifest_v1', 'role': 'client',
            'binary_path': '/usr/local/bin/aegis-client',
            'binary_sha256': hashlib.sha256(b'fixture-client').hexdigest()}))
        binary = self.root / 'usr/local/bin/aegis-client'
        binary.parent.mkdir(parents=True); binary.write_bytes(b'fixture-client')
        self.config = self.root / 'etc/aegis/client'
        (self.config / 'device-bundle').mkdir(parents=True)
        (self.config / 'device-bundle/bundle.json').write_text(json.dumps({
            'schema': 'aegis_device_bundle_v3', 'product_mode': 'socks-only', 'udp': False}))
        self.toml = ('mode="relay"\n[ingress]\nprimary="socks5"\n[relay]\n'
                     'auth_token=""\nca_cert="/etc/aegis/client/ca.pem"\n[relay.inner_tls]\n'
                     'server_ca="/etc/aegis/client/inner-ca.pem"\n'
                     'cert="/var/lib/aegis-identity/client/device.pem"\n'
                     'key="/var/lib/aegis-identity/client/device.key"\n')
        (self.config / 'aegis.toml').write_text(self.toml)
        self.unit = self.root / 'etc/systemd/system/aegis-client.service'
        self.unit.parent.mkdir(parents=True)
        self.base = b'[Service]\nExecStart=/usr/local/bin/aegis-client --config /etc/aegis/client/aegis.toml\n'
        base = self.root / 'usr/lib/systemd/system/aegis-client.service'
        base.parent.mkdir(parents=True); base.write_bytes(self.base)
        self.unit.write_bytes(self.base.rstrip(b'\n').replace(
            b'/usr/local/bin/aegis-client --config',
            b'/usr/local/bin/aegis-client --device-online-bundle /etc/aegis/client/device-bundle --config') +
            b'\n[Service]\nType=notify\nNotifyAccess=main\nTimeoutStartSec=180\nRestart=on-failure\nRestartSec=30\n')
        for name in ('aegis-device-egress-guard.sh', 'aegis-ubuntu-uninstall.sh'):
            path = self.root / 'usr/local/lib/aegis/helpers' / name
            path.parent.mkdir(parents=True, exist_ok=True); path.write_text('fixture')

    def mapped(self, path):
        path = str(path)
        return Path(path) if path.startswith(str(self.root) + '/') else self.root / path.lstrip('/')

    def run_removal(self):
        def read(path, *args, **kwargs):
            leaf = self.mapped(path)
            if leaf.is_symlink():
                raise COORD.Refused()
            return leaf.read_bytes()
        def output(argv, **kwargs):
            self.calls.append(argv)
            if argv[-1] == 'package-handoff':
                self.unit.unlink()
                # Simulate the existing, separately tested package handoff.
                for child in self.metadata.iterdir(): child.unlink()
                self.metadata.rmdir()
                return b'handoff=passive-package\n'
            if argv[:4] == ['/usr/sbin/nft', 'list', 'tables']:
                return self.tables
            if argv[-1] == 'package-handoff-preflight':
                if self.preflight_fails: raise COORD.Refused()
                return b''
            if argv[0] in ('/usr/sbin/iptables-save', '/usr/sbin/ip6tables-save', '/usr/sbin/ip'):
                return b''
            raise AssertionError(argv)
        with mock.patch.object(COORD.sys, 'platform', 'linux'), \
             mock.patch.object(COORD.os, 'geteuid', return_value=0), \
             mock.patch.object(COORD, 'Path', side_effect=self.mapped), \
             mock.patch.object(COORD, 'bounded_root_bytes', side_effect=read), \
             mock.patch.object(COORD, '_root_owned_dir'), \
             mock.patch.object(COORD, '_retire_disarmed_install_dir'), \
             mock.patch.object(COORD, '_passive_removal_journal_kind', return_value=None), \
             mock.patch.object(COORD, 'call_output', side_effect=output):
            COORD.prepare_package_removal()
            self.assertFalse(self.unit.exists(), 'SOCKS explicit unit was not handed back')
            self.assertFalse(self.metadata.exists())

    def test_p1_enrolled_socks_uses_the_existing_proved_package_handoff(self):
        self.run_removal()
        actions = [call[-1] for call in self.calls]
        self.assertLess(actions.index('package-handoff-preflight'), actions.index('package-handoff'))

    def test_p1_foreign_identity_config_is_refused_before_handoff(self):
        (self.config / 'aegis.toml').write_text(self.toml.replace('/device.key', '/other.key'))
        with self.assertRaises(COORD.Refused): self.run_removal()
        self.assertFalse(any(call[-1] == 'package-handoff' for call in self.calls))

    def test_p1_changed_unit_is_refused_before_handoff(self):
        self.unit.write_bytes(self.unit.read_bytes() + b'ExecStartPost=/foreign\n')
        with self.assertRaises(COORD.Refused): self.run_removal()

    def test_p1_wide_public_mode_cannot_authorize_socks_removal(self):
        (self.config / 'device-bundle/bundle.json').write_text(json.dumps({
            'schema': 'aegis_device_bundle_v3', 'product_mode': 'full-wide-tun', 'udp': True}))
        with self.assertRaises(COORD.Refused): self.run_removal()

    def test_p1_linked_profile_is_refused(self):
        path = self.metadata / 'wide-profile.json'
        path.rename(self.metadata / 'other.json'); path.symlink_to('other.json')
        with self.assertRaises(COORD.Refused): self.run_removal()

    def test_p1_unknown_metadata_is_not_passive_socks(self):
        (self.metadata / 'unknown-owner.json').write_text('{}')
        with self.assertRaises(COORD.Refused): self.run_removal()

    def test_p1_missing_install_receipt_refuses(self):
        (self.metadata / 'install-manifest.json').unlink()
        with self.assertRaises(COORD.Refused): self.run_removal()

    def test_p1_unknown_dropin_refuses(self):
        dropins = self.unit.with_name('aegis-client.service.d')
        dropins.mkdir(); (dropins / 'foreign.conf').write_text('[Service]\n')
        with self.assertRaises(COORD.Refused): self.run_removal()

    def test_p1_unowned_guard_table_refuses(self):
        self.tables = b'table inet aegis_unknown_guard\n'
        with self.assertRaises(COORD.Refused): self.run_removal()

    def test_p1_failed_payload_proof_never_hands_off_or_deletes(self):
        self.preflight_fails = True
        with self.assertRaises(COORD.Refused): self.run_removal()
        self.assertTrue(self.unit.exists())
        self.assertTrue((self.metadata / 'install-manifest.json').exists())
        self.assertFalse(any(call[-1] == 'package-handoff' for call in self.calls))

    def test_p1_terminal_source_owner_refuses(self):
        (self.root / 'etc/aegis-auto-terminal-source.json').write_text('{}')
        with self.assertRaises(COORD.Refused): self.run_removal()

    def test_p1_terminal_store_owner_refuses(self):
        (self.root / 'etc/aegis-auto-terminal-store.json').write_text('{}')
        with self.assertRaises(COORD.Refused): self.run_removal()


if __name__ == '__main__':
    unittest.main()
