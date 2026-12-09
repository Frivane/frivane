#!/usr/bin/env python3
"""Source wiring only: not Rust execution, PID1, signing, or TLS acceptance."""
import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / 'aegis-provision/installer/install-own-server.py'
EXPECTED = ('aegis-own-leaf-renewal.timer', 'aegis-own-leaf-renewal.service')


class RotationWiring(unittest.TestCase):
    def test_removal_owns_rust_units_but_legacy_update_rollback_does_not(self):
        source = INSTALLER.read_text()
        tree = ast.parse(source)
        assignments = {t.id: node.value for node in tree.body if isinstance(node, ast.Assign)
                       for t in node.targets if isinstance(t, ast.Name)}
        self.assertEqual(ast.literal_eval(assignments['RUST_LIFECYCLE_UNITS']), EXPECTED)
        self.assertFalse(set(EXPECTED) & set(ast.literal_eval(assignments['UNIT_NAMES'])))
        functions = {node.name: ast.get_source_segment(source, node) for node in tree.body
                     if isinstance(node, ast.FunctionDef)}
        self.assertIn('for name in (*UNIT_NAMES, *RUST_LIFECYCLE_UNITS):', functions['remove'])
        for name in ('write_units', 'rollback', 'update_paths'):
            self.assertNotIn('RUST_LIFECYCLE_UNITS', functions[name])
            for unit in EXPECTED:
                self.assertNotIn(unit, functions[name])

    def test_job_shares_the_existing_installer_lock(self):
        self.assertIn('RUN_LOCK = Path("/run/aegis-own.lock")', INSTALLER.read_text())
        job = (ROOT / 'aegis-server/src/own_server/renewal_job.rs').read_text()
        self.assertIn('Path::new("/run/aegis-own.lock")', job)
        self.assertIn('libc::LOCK_EX | libc::LOCK_NB', job)
        self.assertIn('zeroize::Zeroizing::new', job)
        self.assertNotIn('Command::', job)

    def test_boot_lock_file_is_written_with_the_units_and_removed_with_the_server(self):
        boot = (ROOT / 'aegis-server/src/own_server/renewal_boot.rs').read_text()
        self.assertIn('f /run/aegis-own.lock 0600 root root - -', boot)
        self.assertIn('"/etc/tmpfiles.d"', boot)
        self.assertIn('"aegis-own.conf"', boot)
        units = (ROOT / 'aegis-server/src/own_server/renewal_units.rs').read_text()
        install = units[units.index('pub(super) fn install('):units.index('\nfn ensure_file(')]
        self.assertLess(install.index('renewal_boot::BODY'), install.index('systemctl(timer_activation('))
        self.assertIn('&["enable", TIMER]', units)
        self.assertIn('&["enable", "--now", TIMER]', units)
        source = INSTALLER.read_text()
        remove = source[source.index('\ndef remove() -> None:'):source.index('\ndef rollback_plan')]
        self.assertLess(remove.index('remove_boot_file()'), remove.index('shutil.rmtree('))
        self.assertIn('"reset-failed", *UNIT_NAMES, *RUST_LIFECYCLE_UNITS', remove)

    def test_all_production_tls_loaders_attach_the_resolver(self):
        for name in ('aegis-core/src/secure_channel/server_tls.rs',
                     'aegis-core/src/secure_channel/enrollment_tls.rs',
                     'aegis-server/src/tls.rs',
                     'aegis-server/src/enrollment_service.rs',
                     'aegis-server/src/session/quic.rs'):
            with self.subTest(path=name):
                self.assertIn('server_identity::resolver(', (ROOT / name).read_text())

    def test_paired_policy_and_post_commit_owner_hook_are_present(self):
        owner = (ROOT / 'aegis-provision/src/lifecycle_time.rs').read_text()
        server = (ROOT / 'aegis-server/src/own_server.rs').read_text()
        self.assertIn('certificate_time::observe(', owner)
        self.assertIn('certificate_time::STATUS_SCHEMA', server)
        hook = (ROOT / 'aegis-provision/src/install_lifecycle.rs').read_text()
        self.assertIn('OwnerAction::ConfigureCertificateRenewal', hook)
        self.assertIn('ErrorCode::CommitApplied', hook)


if __name__ == '__main__':
    unittest.main()
