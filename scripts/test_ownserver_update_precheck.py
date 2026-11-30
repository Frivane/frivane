#!/usr/bin/env python3
"""Read-only/profile-race regressions; no SSH, root, Cargo or service actions."""
from contextlib import ExitStack, redirect_stderr
import ast
import hashlib
import importlib.util
import inspect
import io
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
G1_SPEC = importlib.util.spec_from_file_location('ownserver_g1_source', ROOT / 'scripts/ownserver_g1_source.py')
G1 = importlib.util.module_from_spec(G1_SPEC)
G1_SPEC.loader.exec_module(G1)


class UpdatePrecheck(unittest.TestCase):
    def test_g1_mirror_matches_rust_assertions_on_formatted_install_source(self):
        rust = (ROOT / 'aegis-provision/src/install_tests.rs').read_text()
        body = rust.split('fn installer_g1_retained_gate_precedes_ordinary_mutations()', 1)[1].split('\n#[test]', 1)[0]
        operands = body.split('for operand in [', 1)[1].split('] {', 1)[0]
        self.assertEqual(ast.literal_eval('[' + operands + ']'), G1.OPERANDS)
        for anchor in ['async fn drive(', '\nfn plan_decision(', G1.BRANCH,
                       '\n    }', 'session.upload(&binary, "0700", &package.server)',
                       'run_remote(', 'update_precheck::prepare(',
                       'if plan != Plan::Reuse && !facts.nft', 'package_guard::prepare(']:
            # Confirm that Rust really uses these literals, not only the mirror.
            self.assertIn(json.dumps(anchor, ensure_ascii=False), body)
        G1.check((ROOT / 'aegis-provision/src/install.rs').read_text())

    def test_g1_removed_and_after_package_prepare_mutants_are_red(self):
        source = (ROOT / 'aegis-provision/src/install.rs').read_text()
        for name, mutant in G1.mutants(source).items():
            with self.subTest(mutant=name):
                with self.assertRaises((AssertionError, ValueError)):
                    G1.check(mutant)

    def installer(self):
        path = ROOT / 'aegis-provision/installer/install-own-server.py'
        spec = importlib.util.spec_from_file_location('update_fixture', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_changed_snapshot_refuses_before_binary_or_journal_mutation(self):
        module = self.installer()
        with tempfile.TemporaryDirectory(prefix='own-update-precheck-') as directory, ExitStack() as stack:
            root = Path(directory)
            bundle = root / 'bundle'; bundle.mkdir()
            (bundle / 'bundle.json').write_bytes(b'{"changed":true}')
            (root / 'ca.pem').write_bytes(b'fixture-ca')
            for name, value in [('ETC', root), ('BUNDLE', bundle), ('STATE', root / 'state')]:
                stack.enter_context(patch.object(module, name, value))
            for name in ('require_root', 'preflight_firewall', 'ensure_dirs', 'ensure_accounts', 'run', 'progress', 'emit'):
                stack.enter_context(patch.object(module, name))
            install = stack.enter_context(patch.object(module, 'install_binary'))
            journal = stack.enter_context(patch.object(module, 'claim_journal', return_value='ab' * 16))
            arguments = {'expected_bundle_digest': '0' * 64} if 'expected_bundle_digest' in inspect.signature(module.materials).parameters else {}
            refused = False
            try:
                module.materials(root / 'source', 'ab' * 32, 'x86_64', '192.0.2.1', 'update', **arguments)
            except module.Fail as error:
                refused = True
                self.assertFalse(error.rollback, 'a pre-write snapshot refusal must not roll another journal back')
                self.assertEqual((error.code, error.detail),
                                 ('update_profile_changed', 'profile_prepare_started'))
                self.assert_wire_reason(module, error)
            self.assertTrue(refused, 'changed profile was not checked under the material lock')
            install.assert_not_called()
            journal.assert_not_called()

    def retained_refusal(self, incompatible, expected):
        module = self.installer()
        network = {'public_ports': [], 'public_enroll_port': 443,
                   'authority_sandbox': '', 'refresh_sandbox': ''}
        if not incompatible:
            del network['refresh_sandbox']
        reads = {'bundle.json': b'fixture-profile',
                 'server.toml': b'changed' if incompatible else b'fixture-server',
                 'authority.toml': b'fixture-authority'}
        with ExitStack() as stack:
            # Execute the real producer branches, not a copied implementation.
            # No candidate process, root, host write, compiler or network allowed.
            stack.enter_context(patch.object(module.subprocess, 'run', side_effect=AssertionError('process forbidden')))
            stack.enter_context(patch.object(module, 'run', side_effect=[
                json.dumps(network).encode(), b'fixture-wire', b'fixture-authority']))
            stack.enter_context(patch.object(module, 'read_regular', side_effect=lambda path, limit: reads[path.name]))
            stack.enter_context(patch.object(module, 'profile_quic_port', return_value=None))
            stack.enter_context(patch.object(module, 'server_toml', return_value='fixture-server'))
            with self.assertRaises(module.Fail) as caught:
                module.retained_update_network(Path('fixture-candidate'), '192.0.2.1', 443, 9445, 'ab' * 32)
        self.assertEqual((caught.exception.code, caught.exception.detail, caught.exception.rollback),
                         ('update_profile_changed', expected, False))
        self.assert_wire_reason(module, caught.exception)

    def assert_wire_reason(self, module, error):
        output = io.StringIO()
        with redirect_stderr(output):
            module.write_error(error.code, error.detail)
        self.assertEqual(json.loads(output.getvalue()),
                         {'error': 'update_profile_changed', 'detail': error.detail})

    def test_incompatible_retained_configuration_has_a_fixed_reason(self):
        self.retained_refusal(True, 'profile_incompatible')

    def test_incomplete_retained_plan_has_a_distinct_fixed_reason(self):
        self.retained_refusal(False, 'profile_plan_incomplete')

    def test_every_profile_refusal_producer_has_an_exact_allowlisted_reason(self):
        source = ROOT / 'aegis-provision/installer/install-own-server.py'
        sites = []
        for function in ast.parse(source.read_text()).body:
            if not isinstance(function, ast.FunctionDef):
                continue
            for node in ast.walk(function):
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                        and node.func.id == 'Fail' and node.args
                        and isinstance(node.args[0], ast.Constant)
                        and node.args[0].value == 'update_profile_changed'):
                    sites.append((function.name, ast.literal_eval(node.args[1])))
        self.assertCountEqual(sites, [
            ('retained_update_network', 'profile_incompatible'),
            ('retained_update_network', 'profile_plan_incomplete'),
            ('materials', 'profile_prepare_started'),
        ])
        advice = (ROOT / 'aegis-provision/src/update_profile_advice.rs').read_text()
        self.assertEqual(set(re.findall(r'const \w+: &str = "([a-z_]+)";', advice)),
                         {detail for _, detail in sites})

    def test_canonical_installer_hash_matches_the_server_local_pin(self):
        installer = ROOT / 'aegis-provision/installer/install-own-server.py'
        owner = ROOT / 'aegis-server/src/own_server/package_guard/owner_update.rs'
        pin = re.search(r'const INSTALLED_INSTALLER_SHA256: &str =\s*"([0-9a-f]{64})";', owner.read_text())
        self.assertIsNotNone(pin)
        self.assertEqual(pin.group(1), hashlib.sha256(installer.read_bytes()).hexdigest())

    def test_client_precheck_precedes_even_the_binary_upload(self):
        source = (ROOT / 'aegis-provision/src/install.rs').read_text()
        start = source.index('async fn drive(')
        upload = source.index('package_guard::prepare(', start)
        self.assertTrue('update_precheck::prepare(' in source[start:upload], 'profile mismatch is still detected after replacing the binary')
        guard = (ROOT / 'aegis-provision/src/install_package_guard.rs').read_text()
        self.assertIn('session.upload(binary, "0700", &package.server)', guard)
        self.assertLess(upload, source.index('"materials".into()', start))


if __name__ == '__main__':
    unittest.main()
