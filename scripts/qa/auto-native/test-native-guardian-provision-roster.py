#!/usr/bin/env python3
"""The R10 native provision installs every file the guardian's provision needs.

r22a (6 November 2026) refused at `native_generic_guardian_provision_failed`:
since 9a185be2 the guardian's provision receipt also hashes the terminal
migration sources (TERMINAL_INSTALLED_SOURCES), which install.sh installs but
the controller's passive guardian provisioning did not. No VM or root action
runs here; installation calls are recorded, the guardian's own table decides.
"""
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sys.path.insert(0, str(ROOT / 'scripts/lib'))
controller = load('r10_controller_roster', ROOT / 'scripts/security/run-installer-auto-native-ci-r10.py')
guardian = load('guardian_roster', ROOT / 'scripts/lib/aegis_auto_guardian.py')


class FakeBootstrap:
    def __init__(self, active):
        self.active = active
        self.final_roster = None

    def __call__(self, library, source_pins):
        self.library = library
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def verify(self, final_roster=None):
        self.final_roster = set(final_roster)


class GuardianProvisionRoster(unittest.TestCase):
    def provision(self, active):
        installed = {}
        bootstrap = FakeBootstrap(active)

        def install(source_path, installed_path, mode, source_pins, bootstrap=None):
            self.assertIn(source_path, source_pins)
            installed[Path(installed_path)] = (source_path, mode)

        pins = {name: 'a' * 64 for name in controller.SOURCES}
        pins.update({'scripts/lib/' + name: 'a' * 64 for name in controller._NATIVE_BOOTSTRAP_NAMES})
        refused = SimpleNamespace(returncode=1, stdout=b'', stderr=b'')
        with mock.patch.object(controller, '_NativeBootstrapHelpers', bootstrap), \
             mock.patch.object(controller, '_install_exact_source', side_effect=install), \
             mock.patch.object(controller.subprocess, 'run', return_value=refused):
            with self.assertRaisesRegex(RuntimeError, 'native_generic_guardian_provision_failed'):
                controller.install_passive_generic_guardian(Path('/opt/x/aegis-client-test'), pins)
        return installed, bootstrap

    def test_every_terminal_installed_source_is_provisioned_with_its_mode(self):
        installed, _ = self.provision(active=False)
        retained = {field: source for field, source, _ in guardian.TERMINAL_RETAINED_SOURCES}
        for field, path, mode in guardian.TERMINAL_INSTALLED_SOURCES:
            with self.subTest(field=field):
                self.assertIn(path, installed)
                self.assertEqual(installed[path], (retained[field], mode))

    def test_bootstrap_roster_names_the_terminal_library_members(self):
        installed, bootstrap = self.provision(active=True)
        library = Path('/usr/local/lib/aegis/helpers/lib')
        members = {path.name for path in installed if path.parent == library}
        members |= set(controller._NATIVE_BOOTSTRAP_NAMES)
        self.assertEqual(bootstrap.final_roster, members)
        for _, path, _ in guardian.TERMINAL_INSTALLED_SOURCES:
            if path.parent == library:
                self.assertIn(path.name, bootstrap.final_roster)


if __name__ == '__main__':
    unittest.main()
