#!/usr/bin/env python3
"""Source/constructor hooks only, not Rust/TLS/PID1 functional evidence."""
from pathlib import Path
import importlib.util
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('constructor_helpers', ROOT / 'scripts/test_own_server_lifecycle_constructors.py')
HELPERS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HELPERS)


class Rotation2(unittest.TestCase):
    def test_keyring_literals_carry_route_owner(self):
        count = 0
        for path in (ROOT / 'aegis-server/src/session').rglob('*.rs'):
            masked = HELPERS.mask_literals(path.read_text())
            for match in re.finditer(r'\bTunnelAuthKeyring\s*\{', masked):
                if re.search(r'(?:->|impl|struct)\s*(?:\w+::)*$', masked[max(0, match.start()-25):match.start()]):
                    continue
                depth, end = 1, match.end()
                while depth:
                    depth += (masked[end] == '{') - (masked[end] == '}')
                    end += 1
                self.assertIn('enrolled_routes:', masked[match.end():end], str(path))
                count += 1
        self.assertEqual(count, 10)

    def test_admission_lease_survives_budget_transforms(self):
        text = (ROOT / 'aegis-server/src/session.rs').read_text()
        body = text.split('impl AdmissionBudget {', 1)[1].split('pub(crate) struct TunnelAuthKeyring', 1)[0]
        self.assertIn('route_lease: None', body)
        self.assertIn('route_lease: self.route_lease', body)
        self.assertIn('..self.clone()', body)
        self.assertIn('if self.route_lease.is_none()', body)

    def test_cutoff_uses_existing_cleanup_not_a_detached_abort(self):
        text = (ROOT / 'aegis-server/src/session/secure.rs').read_text()
        self.assertEqual(text.count('own_server_routes::expired(route_lease.as_ref())'), 2)
        end = text.rsplit('let result = tokio::select!', 1)[1]
        self.assertLess(end.index('own_server_routes::expired'), end.index('cancel_and_join_until'))
        self.assertIn('authorization.revoked()', end)

    def test_disk_fence_is_before_clock_and_final_cache_publication(self):
        text = (ROOT / 'aegis-server/src/own_server_routes/store.rs').read_text()
        self.assertLess(text.index('self.write(&dirty)?'), text.index('sample()?'))
        self.assertLess(text.index('self.write(&journal)?'), text.index('Ok(view)'))
        self.assertIn('stage.as_file().sync_all()', text)
        self.assertIn('sync_directory(&parent)', text)
        runtime = (ROOT / 'aegis-server/src/own_server_routes.rs').read_text()
        self.assertIn('journal.dirty', runtime)
        self.assertIn('journal.retired', runtime)

    def test_early_verifier_delegates_crypto_and_has_no_file_reads(self):
        text = (ROOT / 'aegis-core/src/secure_channel/early_device_verifier.rs').read_text()
        for method in ('verify_client_cert', 'verify_tls12_signature', 'verify_tls13_signature',
                       'client_auth_mandatory', 'root_hint_subjects', 'supported_verify_schemes'):
            self.assertIn('self.delegate.' + method, text)
        self.assertNotIn('std::fs', text)
        self.assertNotIn('::assertion()', text)
        self.assertIn('Error::General("device policy unavailable"', text)


if __name__ == '__main__':
    unittest.main()
