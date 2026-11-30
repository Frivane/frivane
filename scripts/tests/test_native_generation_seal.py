"""Secret containment and independent cleanup regressions for the native fixture."""
import ast
import importlib.util
from pathlib import Path
import sys
import types
import unittest
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / 'qa/test-native-generation-seal.py'
spec = importlib.util.spec_from_file_location('native_generation_seal_qa', SOURCE)
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


class NativeSealFixtureTests(unittest.TestCase):
    def test_generated_credentials_and_private_keys_are_removed_before_bound(self):
        credential = 'generated-sensitive-test-credential'
        hexadecimal = 'a7' * 32
        private_key = '-----BEGIN PRIVATE KEY-----\nfixture-private-bytes\n-----END PRIVATE KEY-----'
        raw = ('prefix\n' * 100 + private_key + '\n' + credential + '\n' +
               hexadecimal + '\nauth_token = "opaque-password"\n' +
               'Traceback (most recent call last):\n  File "<stdin>", line 17, in need\nAssertionError\n')
        result = fixture.diagnostic_excerpt(raw.encode(), [credential])
        for value in (credential, hexadecimal, 'fixture-private-bytes', 'opaque-password'):
            self.assertNotIn(value, result)
        self.assertIn('line 17, in need', result)
        self.assertIn('AssertionError', result)
        self.assertLessEqual(len(result), 8192)
        self.assertLessEqual(len(result.splitlines()), 48)

    def test_v2_and_indexed_refusal_phases_survive_receipt_filter(self):
        expected = [
            'AUTO_V2_HELPER_REFUSED operation=admit-fresh-package phase=installed_file:0 class=refused line=142',
            'AUTO_V2_INSTALL_REFUSED phase=admit_fresh_package',
            'AEGIS_INSTALL_REFUSED phase=client_install rc=1',
        ]
        raw = ('noise\n'+'\n'.join(expected)+'\nauth_token = private\n').encode()
        self.assertEqual(fixture.diagnostic_lines(raw), expected)

    def test_independent_timer_stays_armed_until_product_units_are_stopped(self):
        tree = ast.parse(SOURCE.read_text())
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Attribute) and node.func.attr == 'write_text'
                 and isinstance(node.func.value, ast.Name) and node.func.value.id == 'cleanup']
        self.assertEqual(len(calls), 1)
        cleanup = ast.literal_eval(calls[0].args[0])
        timer = 'aegis-native-seal-cleanup.timer'
        own_service = 'aegis-native-seal-cleanup.service'
        state = {timer: 'active', own_service: 'active',
                 'aegis-native-seal-relay.service': 'active', 'aegis-client.service': 'active'}
        stopped = []

        def check_output(argv, **kwargs):
            if argv[1] == 'list-units':
                return '\n'.join(f'{unit} loaded {active} running description'
                                 for unit, active in state.items())
            self.assertEqual(argv[:2], ['systemctl', 'show'])
            unit = argv[2]
            self.assertEqual(state[timer], 'active')
            pid = '0' if state[unit] == 'inactive' else '123'
            return f'LoadState=loaded\nActiveState={state[unit]}\nMainPID={pid}\nControlPID=0\n'

        def run(argv, **kwargs):
            self.assertEqual(argv[:2], ['systemctl', 'stop'])
            self.assertNotIn(timer, argv[2:])
            self.assertNotIn(own_service, argv[2:])
            for unit in argv[2:]:
                state[unit] = 'inactive'
                stopped.append(unit)
            return types.SimpleNamespace(returncode=0)

        fake = types.SimpleNamespace(check_output=check_output, run=run)
        with mock.patch.dict(sys.modules, {'subprocess': fake}):
            exec(compile(cleanup, '<actual-native-fixture-cleanup>', 'exec', dont_inherit=True), {})
        self.assertCountEqual(stopped, ['aegis-native-seal-relay.service', 'aegis-client.service'])
        self.assertEqual(state[timer], 'active')


    def run_disappearing_cleanup(self, rc, missing=True, active=False):
        tree = ast.parse(SOURCE.read_text())
        call = next(node for node in ast.walk(tree) if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute) and node.func.attr == 'write_text'
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == 'cleanup')
        cleanup = ast.literal_eval(call.args[0])
        names = ('aegis-auto@collected.service', 'aegis-client.service')
        def check_output(argv, **kwargs):
            if argv[1] == 'list-units':
                return '\n'.join(f'{n} loaded active running fixture' for n in names)
            vanished = missing and argv[2] == names[0]
            running = active and argv[2] == names[1]
            return ('LoadState='+('not-found' if vanished else 'loaded')+'\n'+
                    'ActiveState='+('active' if running else 'inactive')+'\n'+
                    'MainPID='+('123' if running else '0')+'\nControlPID=0\n')
        fake = types.SimpleNamespace(check_output=check_output,
                                     run=lambda *a, **k: types.SimpleNamespace(returncode=rc))
        with mock.patch.dict(sys.modules, {'subprocess': fake}):
            exec(compile(cleanup, '<actual-native-cleanup>', 'exec', dont_inherit=True), {})

    def test_collected_transient_exit_five_requires_fresh_missing_readback(self):
        self.run_disappearing_cleanup(5)
        with self.assertRaises(AssertionError):
            self.run_disappearing_cleanup(5, missing=False)

    def test_stop_errors_and_remaining_processes_fail_cleanup(self):
        with self.assertRaises(AssertionError):
            self.run_disappearing_cleanup(1)
        with self.assertRaises(AssertionError):
            self.run_disappearing_cleanup(5, active=True)

    def test_failed_cleanup_never_emits_pass_or_disarms_timer(self):
        receipt = {'passed': False, 'product_checks_passed': True}
        with mock.patch.object(fixture.subprocess, 'run', side_effect=RuntimeError('cleanup failed')) as run:
            with self.assertRaises(RuntimeError):
                fixture.finish_cleanup(receipt, Path('/fixture/cleanup.py'), 'fixture')
        self.assertFalse(receipt['passed'])
        self.assertNotIn('cleanup_completed', receipt)
        self.assertEqual(run.call_count, 1)

    def test_overall_pass_requires_product_checks_and_fresh_inactive_timer(self):
        for product_pass in (False, True):
            receipt = {'passed': False, 'product_checks_passed': product_pass}
            with mock.patch.object(fixture.subprocess, 'run', return_value=types.SimpleNamespace(stdout='inactive\n')):
                fixture.finish_cleanup(receipt, Path('/fixture/cleanup.py'), 'fixture')
            self.assertEqual(receipt['passed'], product_pass)
            self.assertTrue(receipt['cleanup_completed'])
        receipt = {'passed': False, 'product_checks_passed': True}
        with mock.patch.object(fixture.subprocess, 'run', return_value=types.SimpleNamespace(stdout='active\n')):
            with self.assertRaises(AssertionError):
                fixture.finish_cleanup(receipt, Path('/fixture/cleanup.py'), 'fixture')
        self.assertFalse(receipt['passed'])


if __name__ == '__main__':
    unittest.main()
