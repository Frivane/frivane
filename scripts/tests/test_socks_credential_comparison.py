#!/usr/bin/env python3
"""Short source contract: SOCKS credentials reach fixed SHA-256 comparison."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class CredentialComparison(unittest.TestCase):
    def test_socks_uses_the_shared_digest_comparison_for_both_values(self):
        source = (ROOT / 'aegis-client/src/socks5.rs').read_text()
        comparison = source.split('fn ct_eq(', 1)[1].split('\npub use ', 1)[0]
        self.assertTrue('credential_digest::matches(a, b)' in comparison)
        self.assertFalse('.len()' in comparison)
        self.assertIn('let user_ok = ct_eq(&uname, cfg.expected_user.as_bytes());', source)
        self.assertIn('let pw_ok = ct_eq(&password, cfg.expected_password.as_bytes());', source)

    def test_subtle_only_receives_fixed_length_hashes(self):
        path = ROOT / 'aegis-core/src/credential_digest.rs'
        self.assertTrue(path.is_file(), 'fixed digest comparison is missing')
        source = path.read_text()
        self.assertIn('Sha256::digest(candidate)', source)
        self.assertIn('Sha256::digest(expected)', source)
        self.assertEqual(source.count('[u8; 32]'), 2)
        self.assertIn('candidate.ct_eq(&expected)', source)
        self.assertNotIn('.len()', source)


if __name__ == '__main__':
    unittest.main()
