#!/usr/bin/env python3
"""Rootless config/source contracts, not execution of smoke/KVM/Cargo lanes."""
from pathlib import Path
import re
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
RUST_FIXTURES = (
    'aegis-server/src/session/grpc/secure_tests.rs',
    'aegis-server/src/session/grpc/secure_liu_tests.rs',
    'aegis-server/src/session/grpc/secure_research_matrix_tests.rs',
)


class LabPolicy(unittest.TestCase):

    def test_rust_local_target_contexts_opt_in(self):
        count = 0
        for name in RUST_FIXTURES:
            text = (ROOT / name).read_text()
            for match in re.finditer(r'ctx\.target_policy\.profile\s*=\s*crate::config::TargetPolicyProfile::FullVpnEgress;', text):
                count += 1
                with self.subTest(path=name, line=text.count('\n', 0, match.start()) + 1):
                    self.assertTrue('ctx.target_policy.allow_local_network = true;' in text[match.end():match.end()+160],
                                    'positive local-target fixture still has the old full-profile contract')
        self.assertEqual(count, 6)

    def test_example_keeps_public_default_and_explicit_false(self):
        policy = tomllib.loads((ROOT / 'aegis-server.toml.example').read_text())['target_policy']
        self.assertEqual(policy['profile'], 'public_internet')
        self.assertTrue(policy.get('allow_local_network') is False)


if __name__ == '__main__':
    unittest.main()
