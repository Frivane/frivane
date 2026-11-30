#!/usr/bin/env python3
"""Source wiring and mocked process recovery; no compiler, root or child tools."""
import ast
import hashlib
import importlib.util
import io
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / 'aegis-provision/installer/install-own-server.py'
FLAG = '--repair-registry-private'


class PrivateRepairDelegation(unittest.TestCase):
    def setUp(self):
        self.source = INSTALLER.read_text()
        self.tree = ast.parse(self.source)

    def body(self, name):
        return next(n for n in self.tree.body if isinstance(n, ast.FunctionDef) and n.name == name).body

    def delegation(self, name, binary):
        body = self.body(name)
        steps = [i for i, step in enumerate(body) if any(
            isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
            and n.func.id == 'maintain_private_registry' for n in ast.walk(step))]
        self.assertEqual(len(steps), 1, 'missing opt-in Rust delegation: ' + name)
        self.assertIn(binary, ast.unparse(body[steps[0]]))
        return body, steps[0]

    def test_normal_update_delegates_after_public_gate_before_strict_readers(self):
        body, index = self.delegation('retained_update_network', 'binary')
        before, after = ast.unparse(ast.Module(body=body[:index], type_ignores=[])), ast.unparse(ast.Module(body=body[index + 1:], type_ignores=[]))
        self.assertIn('profile_incompatible', before)
        self.assertIn('profile_plan_incomplete', before)
        self.assertIn('config-check', after)
        self.assertIn("'enrollment', 'check'", after)
        self.assertNotIn('config-check', before)

    def test_recovery_delegates_before_restored_reader(self):
        body, index = self.delegation('check_restored_registry', 'BIN')
        before = ast.unparse(ast.Module(body=body[:index], type_ignores=[]))
        after = ast.unparse(ast.Module(body=body[index + 1:], type_ignores=[]))
        self.assertNotIn('spawn(argv', before)
        self.assertIn("[str(BIN), 'enrollment', 'check'", after)
        self.assertIn('spawn(argv', after)

    def test_cli_is_local_explicit_and_before_strict_installed_load(self):
        source = (ROOT / 'aegis-server/src/own_server.rs').read_text()
        self.assertIn('mod private_registry_repair;', source)
        self.assertIn('RepairRegistryPrivate {', source)
        self.assertIn('required_unless_present = "apply"', source)
        self.assertLess(source.index('private_registry_repair::run('), source.index('installed::load()?'))
        module = ROOT / 'aegis-server/src/own_server/private_registry_repair.rs'
        self.assertTrue(module.is_file(), 'missing Rust maintenance module')
        self.assertIn('preflight::authorize(', module.read_text())

    def test_no_python_repair_implementation_or_unconditional_enablement(self):
        names = {n.name for n in self.tree.body if isinstance(n, ast.FunctionDef)}
        self.assertNotIn('_private_registry_plan', names)
        self.assertNotIn('repair_private_registry_custody', names)
        self.assertEqual(self.source.count('"repair-registry-private"'), 1)
        self.assertNotIn('AEGIS_OWN_REGISTRY_PRIVATE_REPAIR', self.source)

    def test_installer_pin_matches_canonical_bytes(self):
        source = (ROOT / 'aegis-server/src/own_server/package_guard/owner_update.rs').read_text()
        self.assertIn('"' + hashlib.sha256(INSTALLER.read_bytes()).hexdigest() + '"', source)


class RecoveryBehavior(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('registry_repair_r3', INSTALLER)
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        self.m.PRIVATE_REGISTRY_MAINTENANCE = True

    def test_consent_is_an_explicit_argument_for_one_main_call_not_server_environment(self):
        seen = []
        with patch.dict(os.environ, {'AEGIS_OWN_REGISTRY_PRIVATE_REPAIR': '1'}), \
             patch.object(self.m, 'apply_private_umask'), patch.object(self.m, 'release_run_lock'), \
             patch.object(self.m, 'dispatch', side_effect=lambda command, argv: seen.append(
                 (list(argv), self.m.PRIVATE_REGISTRY_MAINTENANCE)) or 0):
            self.m.main(['installer', 'preflight'])
            self.m.main(['installer', 'preflight', FLAG])
            self.m.main(['installer', 'preflight'])
        self.assertEqual(seen, [(['installer', 'preflight'], False),
                                (['installer', 'preflight'], True),
                                (['installer', 'preflight'], False)])

    def test_old_binary_has_a_typed_refusal_and_action_without_raw_child_output(self):
        child = SimpleNamespace(returncode=2, stdout=b'private-output', stderr=b'private-output')
        with self.assertRaises(self.m.Fail) as error:
            self.m.maintain_private_registry(Path('/fixture/server'), lambda *a, **kw: child)
        self.assertEqual(error.exception.code, 'registry_maintenance_unavailable')
        self.assertIn('verified newer binary', error.exception.detail)
        self.assertNotIn('private-output', error.exception.detail)

    def test_default_off_never_executes_a_child(self):
        self.m.PRIVATE_REGISTRY_MAINTENANCE = False
        with patch.object(self.m.subprocess, 'run', side_effect=AssertionError('child forbidden')):
            self.m.maintain_private_registry(Path('/fixture/server'))

    def test_repair_failure_alone_does_not_prevent_start_that_reader_would_allow(self):
        for maintenance_rc in (1, 2):
            with self.subTest(maintenance_rc=maintenance_rc):
                calls = []
                def spawn(argv, **kwargs):
                    calls.append(argv)
                    return SimpleNamespace(returncode=maintenance_rc if 'repair-registry-private' in argv else 0)
                with patch.object(self.m, 'systemctl_quiet') as start, \
                     patch.object(self.m, 'unit_reports_active', return_value=True), \
                     patch.object(self.m.sys, 'stderr', io.StringIO()) as warnings:
                    self.m.start_restored_units(spawn)
                start.assert_called_once()
                self.assertEqual(len(calls), 2)
                self.assertIn('enrollment', calls[-1])
                self.assertIn('Recovery maintenance warning', warnings.getvalue())

    def test_failed_restored_reader_retains_stopped_retry_hint_and_maintenance_reason(self):
        def spawn(argv, **kwargs):
            return SimpleNamespace(returncode=2 if 'repair-registry-private' in argv else 1)
        with patch.object(self.m, 'systemctl_quiet') as start, \
             patch.object(self.m.sys, 'stderr', io.StringIO()), self.assertRaises(self.m.Fail) as error:
            self.m.start_restored_units(spawn)
        start.assert_not_called()
        self.assertEqual(error.exception.code, 'update_registry_incompatible')
        self.assertIn('registry_maintenance_unavailable', error.exception.detail)
        self.assertIn('server stopped:', error.exception.detail)
        self.assertIn('retry the update', error.exception.detail)

    def test_lost_warning_pipe_does_not_stop_a_validated_restored_server(self):
        def spawn(argv, **kwargs):
            return SimpleNamespace(returncode=2 if 'repair-registry-private' in argv else 0)
        with patch.object(self.m, 'systemctl_quiet') as start, \
             patch.object(self.m, 'unit_reports_active', return_value=True), \
             patch.object(self.m.sys, 'stderr') as stderr:
            stderr.write.side_effect = BrokenPipeError()
            self.m.start_restored_units(spawn)
        start.assert_called_once()

    def test_repair_success_does_not_skip_strict_reader(self):
        calls = []
        def spawn(argv, **kwargs):
            calls.append(argv)
            return SimpleNamespace(returncode=0 if 'repair-registry-private' in argv else 1)
        with self.assertRaises(self.m.Fail):
            self.m.check_restored_registry(spawn)
        self.assertEqual(len(calls), 3)
        self.assertTrue(all('enrollment' in argv for argv in calls[1:]))


if __name__ == '__main__':
    unittest.main()
