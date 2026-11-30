#!/usr/bin/env python3
"""Regression: installer self-tests must not reach system docs or server CLI."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / 'aegis-provision/installer/install-own-server.py'


class Isolation(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location('own_installer', INSTALLER)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module

    def test_system_legal_paths_are_denied_without_opening_them(self):
        module = self.load()
        module.HOST_PATH_HITS = []
        for path in ('/usr/share/doc', '/usr/share/doc/aegis-server/NOTICE'):
            self.assertTrue(module.host_path_hit(path), path)
            with self.assertRaises(PermissionError):
                module.host_path_audit('open', (path, 'w', 0))

    def test_server_execution_is_denied_even_from_a_fixture_path(self):
        module = self.load()
        module.HOST_PATH_HITS = []
        with self.assertRaises(PermissionError):
            module.host_path_audit('subprocess.Popen', (
                '/fixture/aegis-server', ['/fixture/aegis-server', 'publish-legal-notices']))

    def test_complete_installer_self_test(self):
        result = subprocess.run([sys.executable, '-I', '-B', str(INSTALLER), 'self-test'],
                                capture_output=True, timeout=120)
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr).decode())
        self.assertIn(b'self-test ok', result.stdout)


if __name__ == '__main__':
    unittest.main()
