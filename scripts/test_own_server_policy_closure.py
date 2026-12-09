#!/usr/bin/env python3
"""Policy-crate notice/export scope, without Cargo or frozen R10 controls."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = (
    'aegis-own-server-policy/Cargo.toml',
    'aegis-own-server-policy/README.md',
    'aegis-own-server-policy/src/build_floor.rs',
    'aegis-own-server-policy/src/certificate_time.rs',
    'aegis-own-server-policy/src/certificate_time/tests.rs',
    'aegis-own-server-policy/src/lib.rs',
    'aegis-own-server-policy/src/manifest.rs',
    'aegis-own-server-policy/src/manifest/dual.rs',
    'aegis-own-server-policy/src/manifest/dual_tests.rs',
    'aegis-own-server-policy/src/manifest/tests.rs',
    'aegis-own-server-policy/src/release_authority.rs',
    'aegis-own-server-policy/src/release_authority/tests.rs',
    'aegis-own-server-policy/src/release_keys.rs',
    'aegis-own-server-policy/src/route_grace.rs',
    'aegis-own-server-policy/src/route_grace/tests.rs',
    'aegis-own-server-policy/src/tests.rs',
    'aegis-own-server-policy/src/version.rs',
)


class PolicyClosure(unittest.TestCase):
    def test_exact_tracked_crate_roster_is_reviewed(self):
        if (ROOT / '.git').exists():
            paths = subprocess.check_output(['git', 'ls-files', 'aegis-own-server-policy'],
                                            cwd=ROOT).decode().splitlines()
        else:
            paths = sorted(path.relative_to(ROOT).as_posix()
                           for path in (ROOT / 'aegis-own-server-policy').rglob('*')
                           if path.is_file())
        self.assertEqual(tuple(paths), EXPECTED)

    def test_trust_crate_manifest_has_a_current_notice_source_binding(self):
        inventory = json.loads((ROOT / 'packaging/notices/scope-inventory.json').read_text())
        relative = EXPECTED[0]
        self.assertEqual(inventory['source_bindings'].get(relative),
                         hashlib.sha256((ROOT / relative).read_bytes()).hexdigest())



if __name__ == '__main__':
    unittest.main()
