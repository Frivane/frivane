#!/usr/bin/env python3
"""Compare actual own-server rendered units with packaged relay hardening.

Rootless rendering only: no systemd, services or host file modifications.
Repeated SystemCallFilter assignments are compared in order, not flattened.
"""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
OPERATIONAL = {'Type', 'EnvironmentFile', 'WorkingDirectory', 'ExecStart', 'User',
               'Group', 'Restart', 'RestartSec'}


def service(text):
    section = None
    result = {}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith('['):
            section = line
        elif section == '[Service]' and line and not line.startswith('#'):
            key, value = line.split('=', 1)
            result.setdefault(key, []).append(value)
    return result


class UnitHardening(unittest.TestCase):
    def setUp(self):
        path = ROOT / 'aegis-provision/installer/install-own-server.py'
        spec = importlib.util.spec_from_file_location('unit_fixture', path)
        self.installer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.installer)
        baseline = service((ROOT / 'packaging/systemd/aegis-server.service').read_text())
        self.hardening = {k: v for k, v in baseline.items() if k not in OPERATIONAL}

    def assert_parity(self, text):
        actual = service(text)
        for key, expected in self.hardening.items():
            self.assertTrue(key in actual, 'hardening directive missing: ' + key)
            if key in ('AmbientCapabilities', 'CapabilityBoundingSet'):
                self.assertEqual(len(actual[key]), 1, 'capability resets must be explicit')
                self.assertTrue(set(actual[key][0].split()) <= set(expected[0].split()))
            elif key == 'ProtectSystem':
                self.assertIn(actual[key], [expected, ['strict']])
            else:
                self.assertEqual(actual[key], expected, 'hardening drift: ' + key)

    def test_relay_has_packaged_hardening_on_privileged_and_high_ports(self):
        for port in (443, 8443):
            with self.subTest(port=port):
                text = self.installer.relay_unit_text(port)
                self.assert_parity(text)
                self.assertIn('Requires=' + self.installer.FIREWALL_UNIT, text)

    def test_authority_has_same_hardening_and_narrow_capabilities(self):
        for port in (9445, 844):
            text = self.rendered_units(443, port)['aegis-own-authority.service']
            self.assert_parity(text)
            expected = ['CAP_NET_BIND_SERVICE'] if port < 1024 else ['']
            self.assertEqual(service(text)['CapabilityBoundingSet'], expected)
            self.assertEqual(service(text)['AmbientCapabilities'], expected)

    def test_refresh_writer_also_uses_the_same_kernel_boundary(self):
        units = self.rendered_units(443, 9445)
        self.assert_parity(units['aegis-own-registry-refresh.service'])
        self.assertEqual(service(units['aegis-own-registry-refresh.service'])['CapabilityBoundingSet'], [''])

    def rendered_units(self, relay_port, enroll_port):
        units = {}
        with patch.object(self.installer, 'unit', side_effect=lambda name, text: units.update({name: text})), \
             patch.object(self.installer, 'arm'), patch.object(self.installer, 'run'):
            self.installer.write_units(relay_port, enroll_port, False)
        return units

    def test_comparison_rejects_missing_filter_and_widened_capabilities(self):
        text = (ROOT / 'packaging/systemd/aegis-server.service').read_text()
        for mutated in [text.replace('SystemCallFilter=@chown\n', ''),
                        text.replace('CapabilityBoundingSet=CAP_NET_BIND_SERVICE',
                                     'CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SYS_ADMIN')]:
            with self.assertRaises(AssertionError):
                self.assert_parity(mutated)


def load_tests(loader, tests, pattern):
    # CI already invokes this entry point. Keep the independent registry-file
    # custody suite mandatory without loading compiler-consuming QA modules.
    tests.addTests(loader.discover(str(ROOT / 'scripts'), pattern='test_ownserver_registry_permissions.py'))
    tests.addTests(loader.discover(str(ROOT / 'scripts'), pattern='test_ownserver_private_registry_repair.py'))
    return tests


if __name__ == '__main__':
    unittest.main()
