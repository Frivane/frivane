#!/usr/bin/env python3
"""Targeted source regression controls, not a substitute for Rust compilation."""
from pathlib import Path
import re
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]


def mask_literals(source):
    # Retain offsets/newlines; these reviewed modules use ordinary Rust strings.
    pattern = r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/'
    return re.sub(pattern, lambda m: re.sub(r'[^\n]', ' ', m[0]), source, flags=re.S)


def bodies(source, name):
    masked = mask_literals(source)
    result = []
    for match in re.finditer(r'\b' + re.escape(name) + r'\s*\{', masked):
        if re.search(r'\bstruct\s*$', masked[:match.start()]):
            continue
        depth = 1
        end = match.end()
        while depth and end < len(masked):
            depth += (masked[end] == '{') - (masked[end] == '}')
            end += 1
        if depth:
            raise AssertionError('unbalanced source constructor')
        result.append(masked[match.end():end - 1])
    return result


class Constructors(unittest.TestCase):
    def test_independent_mac_lock_carries_shared_policy_and_verifier_edges(self):
        packages = tomllib.loads((ROOT / 'tools/macos/aegis-network-extension/Cargo.lock').read_text())['package']
        core = next(p for p in packages if p['name'] == 'aegis-core')
        self.assertIn('aegis-own-server-policy', core['dependencies'])
        self.assertIn('x509-parser 0.16.0', core['dependencies'])
        policy = [p for p in packages if p['name'] == 'aegis-own-server-policy']
        self.assertEqual(len(policy), 1)
        root = tomllib.loads((ROOT / 'Cargo.lock').read_text())['package']
        expected = next(p for p in root if p['name'] == 'aegis-own-server-policy')
        self.assertEqual(policy[0]['version'], expected['version'])
        self.assertEqual({d.split()[0] for d in policy[0]['dependencies']},
                         {d.split()[0] for d in expected['dependencies']})

    def test_pack_test_constructors_carry_the_required_signed_build(self):
        source = (ROOT / 'aegis-provision/src/main.rs').read_text()
        uses = bodies(source, 'PackArgs')
        self.assertEqual(len(uses), 2)
        for body in uses:
            self.assertRegex(body, r'\bbuild_number\s*:\s*[1-9][0-9]*\b')

    def test_windows_plan_fixture_and_product_initialize_both_added_fields(self):
        uses = []
        for path in ('tools/windows/aegis-winctl/src/own_server.rs',
                     'tools/windows/aegis-winctl/src/own_server/tests.rs'):
            uses.extend(bodies((ROOT / path).read_text(), 'Plan'))
        self.assertEqual(len(uses), 2)
        for body in uses:
            self.assertRegex(body, r'\badopt_legacy_package_state\s*:')
            self.assertRegex(body, r'\bdevice_name\s*:')

    def test_owner_finished_does_not_hide_the_info_argument_type_with_into(self):
        source = (ROOT / 'tools/windows/aegis-winctl/src/tray/screen.rs').read_text()
        body = source.split('fn owner_finished(', 1)[1].split('pub(crate) fn enroll_started', 1)[0]
        self.assertIn('self.info(', body)
        self.assertNotRegex(body, r'\.into\s*\(\s*\)')

    def test_source_control_ignores_braces_inside_strings_and_comments(self):
        self.assertEqual(len(bodies('struct Item { x: String }\nItem { x: "}".into() } // Item {', 'Item')), 1)


if __name__ == '__main__':
    unittest.main()
