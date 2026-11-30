#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('package_legal', ROOT / 'scripts/lib/package-license-metadata.py')
LEGAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LEGAL)


class PackageLegalTests(unittest.TestCase):
    def test_legacy_slash_means_choice_and_conjunction_is_parenthesized(self):
        self.assertEqual(LEGAL.license_expression('Apache-2.0 / MIT'), 'Apache-2.0 OR MIT')
        text = 'name | version | source | SPDX license expression | scopes | upstream license files\n'
        text += 'example | 1.0.0 | registry | MIT OR Apache-2.0 | linux | LICENSE\n'
        text += 'other | 1.0.0 | registry | ISC AND BSD-3-Clause | linux | LICENSE\n\n'
        expression = LEGAL.rpm_license(text)
        self.assertIn('(MIT OR Apache-2.0)', expression)
        self.assertIn('(ISC AND BSD-3-Clause)', expression)

    def test_malformed_expression_and_shell_or_rpm_injection_refuse(self):
        for value in ('MIT AND', '', 'MIT;echo hello', '%{exec}', 'MIT\nBAD', '(MIT', 'MIT)', 'MIT WITH', 'MIT OR OR ISC'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                LEGAL.license_expression(value)

    def test_dep5_contains_full_project_terms_and_notice_reference(self):
        text = LEGAL.dep5('aegis-client', ROOT)
        self.assertIn('Format: https://www.debian.org/', text)
        self.assertIn('/usr/share/doc/aegis-client/THIRD-PARTY-NOTICES', text)
        for name in ('LICENSE-MIT', 'LICENSE-APACHE'):
            for line in (ROOT / name).read_text().splitlines():
                if line:
                    self.assertIn(' ' + line, text)

    def test_scope_and_missing_inventory_are_not_silently_accepted(self):
        with self.assertRaises(ValueError):
            LEGAL.dep5('../unowned', ROOT)
        with self.assertRaises(ValueError):
            LEGAL.rpm_license('not a notice inventory')


if __name__ == '__main__':
    unittest.main()
