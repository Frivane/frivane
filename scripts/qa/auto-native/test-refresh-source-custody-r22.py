#!/usr/bin/env python3
"""The installed DHCP refresh units must be part of native39 source custody."""
import ast
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
REQUIRED = {'packaging/systemd/aegis-device-dhcp-refresh.service',
            'packaging/systemd/aegis-device-dhcp-refresh.timer'}


def extras(path):
    tree = ast.parse((ROOT / path).read_text())
    return next(set(ast.literal_eval(node.value)) for node in ast.walk(tree)
                if isinstance(node, ast.Assign) and any(
                    isinstance(target, ast.Name) and target.id in ('EXTRAS', 'extras')
                    for target in node.targets))


class RefreshSourceCustody(unittest.TestCase):
    def test_production_units_are_bound_by_controller_renewer_and_validator(self):
        for path in REQUIRED:
            self.assertIn(Path(path).name, (ROOT / 'install.sh').read_text())
        for source in ('scripts/security/run-installer-auto-native-ci-r10.py',
                       'scripts/qa/auto-native/renew-pins-r10.py',
                       'scripts/qa/auto-native/validate-cohort-r10.py'):
            with self.subTest(source=source):
                self.assertTrue(REQUIRED <= extras(source), 'unbound installed DHCP unit')

    def test_all_three_source_receipts_pin_the_real_unit_bytes(self):
        for path in ('scripts/security/installer-auto-native-selection-r10.json',
                     'scripts/qa/auto-native/source-composition-r10.json',
                     'scripts/qa/auto-native/cohort-source-binding-r10.json'):
            pins = json.loads((ROOT / path).read_text())['source_pins']
            for unit in REQUIRED:
                with self.subTest(receipt=path, unit=unit):
                    self.assertEqual(pins.get(unit), hashlib.sha256((ROOT / unit).read_bytes()).hexdigest())

    def test_native_selectors_still_include_exactly_39_and_four_ignored(self):
        selection = json.loads((ROOT / 'scripts/security/installer-auto-native-selection-r10.json').read_text())
        self.assertEqual(len(selection['tests']), 39)
        self.assertEqual(len(set(selection['tests'])), 39)
        self.assertEqual(len(selection['include_ignored']), 4)

    def test_host_gate_requires_the_current_403_source_pins(self):
        source = (ROOT / 'scripts/qa/auto-native/prevm-kit-gate-r10.py').read_text()
        self.assertTrue("len(selection['source_pins']) != 233" in source, 'gate must require 233 pins')
        self.assertFalse("len(selection['source_pins']) != 96" in source, 'historical roster is not current')
        self.assertFalse("len(selection['source_pins']) != 93" in source, 'old gate roster remains')


if __name__ == '__main__':
    unittest.main()
