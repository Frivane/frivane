#!/usr/bin/env python3
"""Check scoped policy hooks only; no Rust, root, process UID switch or PID1."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
STORAGE = ROOT / 'aegis-core/src/secure_channel/registry_storage.rs'
POLICY = ROOT / 'aegis-core/src/secure_channel/registry_publication.rs'


class PublicationHooks(unittest.TestCase):
    def test_trust_is_external_fixed_root_pin_and_fixed_new_namespace(self):
        text = POLICY.read_text()
        self.assertIn('const DESCRIPTOR: &str = "/etc/aegis-own/registry-publication.json";', text)
        self.assertIn('const REGISTRY: &str = "/var/lib/aegis-own-registry/registry.json";', text)
        self.assertIn('root_descriptor_file(&facts(&before))', text)
        self.assertNotIn('std::env', text)
        self.assertNotIn('pub struct Binding', text)

    def test_foreign_reader_policy_is_narrowly_checked_before_legacy_fallback(self):
        text = STORAGE.read_text().split('fn open_file(', 1)[1].split('fn read_file(', 1)[0]
        self.assertLess(text.index('publication::open('), text.index('trusted_read_parent('))
        self.assertIn('metadata.uid() != 0 && metadata.uid() != uid', text)
        self.assertIn('metadata.nlink() != 1', text)

    def test_writer_guard_precedes_file_creation_and_replacement_mode_precedes_bytes(self):
        text = STORAGE.read_text().split('fn begin_inner(', 1)[1].split('/// Verified operator read', 1)[0]
        self.assertLess(text.index('publication::require_writer('), text.index('options.open('))
        self.assertIn('metadata.uid() != uid', text)
        self.assertIn('publication::writer_lock(', text)
        text = STORAGE.read_text().split('fn atomic_write(', 1)[1]
        self.assertLess(text.index('publication::prepare_output('), text.index('staging.write_all('))

    def test_root_observation_does_not_make_cancellation_group_readable(self):
        text = STORAGE.read_text().split('fn load_cancellation_intent(', 1)[1].split('fn validate_standalone_cancellation(', 1)[0]
        self.assertIn('publication::private_owner(', text)
        self.assertIn('metadata.mode() & 0o7777 != 0o600', text)
        self.assertIn('RoleFile::Private => 0o600', POLICY.read_text())


if __name__ == '__main__':
    unittest.main()
