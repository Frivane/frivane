#!/usr/bin/env python3
"""Inert source-roster QA, not Rust or installed removal acceptance."""
import ast
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
TIMER = 'aegis-auto-gateway-identity.timer'


def shell_names(source, name):
    body = re.search(r'^' + re.escape(name) + r'=\(\n(.*?)^\)', source, re.M | re.S)
    if body is None:
        raise AssertionError('missing array ' + name)
    names = [line.strip().strip('"') for line in body[1].splitlines() if line.strip()]
    if not names or len(names) != len(set(names)):
        raise AssertionError('empty/duplicate array ' + name)
    return set(names)


def coordinator_units():
    tree = ast.parse((ROOT / 'scripts/lib/aegis_installer_auto_v2.py').read_text())
    nodes = [n for n in tree.body if isinstance(n, ast.Assign) and
             any(isinstance(t, ast.Name) and t.id == 'FRESH_CLIENT_UNITS' for t in n.targets)]
    if len(nodes) != 1:
        raise AssertionError('ambiguous coordinator unit roster')
    names = ast.literal_eval(nodes[0].value)
    if len(names) != len(set(names)):
        raise AssertionError('duplicate coordinator unit')
    return set(names)


class ClientRemovalRoster(unittest.TestCase):
    def rosters(self):
        source = (ROOT / 'scripts/build-split-deb-packages.sh').read_text()
        staged = shell_names((ROOT / 'scripts/build-package-root.sh').read_text(), 'AUTO_SYSTEMD_UNITS')
        protected = shell_names(source, 'CLIENT_AUTO_UNIT_PATHS')
        self.assertTrue(all(p.startswith('etc/systemd/system/') for p in protected))
        return staged, {p.removeprefix('etc/systemd/system/') for p in protected}, coordinator_units()

    def test_protected_unit_name_sets_equal_staging_and_coordinator(self):
        staged, protected, coordinator = self.rosters()
        self.assertIn(TIMER, staged)
        self.assertEqual(staged, protected)
        self.assertEqual(staged, coordinator)

    def test_equal_count_one_list_substitution_is_not_coverage(self):
        rosters = self.rosters()
        for index in range(len(rosters)):
            changed = list(rosters)
            changed[index] = (changed[index] - {TIMER}) | {'aegis-unreviewed.timer'}
            self.assertEqual(len(changed[index]), len(rosters[index]))
            with self.assertRaises(AssertionError):
                self.assertEqual(changed[0], changed[1])
                self.assertEqual(changed[0], changed[2])

    def test_measure_pinned_payload_count_matches_complete_named_roster(self):
        source = (ROOT / 'scripts/build-split-deb-packages.sh').read_text()
        names = ({'usr/local/bin/aegis-client', 'usr/local/bin/aegis-debian13'} |
                 shell_names(source, 'CLIENT_PROTECTED_HELPER_PATHS') |
                 shell_names(source, 'CLIENT_AUTO_UNIT_PATHS'))
        measure = (ROOT / 'tools/measure/src/release_artifacts.rs').read_text()
        body = measure.split('fn both_authenticated_phases_bind_the_complete_protected_payload()', 1)[1]
        count = re.search(r'assert_eq!\(roster\["files"\]\.as_object\(\)\.unwrap\(\)\.len\(\), (\d+)\)', body)
        self.assertIsNotNone(count)
        self.assertEqual(int(count[1]), len(names))

    def test_actual_roster_producer_binds_timer_hash_modes_and_names_in_both_hooks(self):
        source = (ROOT / 'scripts/build-split-deb-packages.sh').read_text()
        names = ({'usr/local/bin/aegis-client', 'usr/local/bin/aegis-debian13'} |
                 shell_names(source, 'CLIENT_PROTECTED_HELPER_PATHS') |
                 shell_names(source, 'CLIENT_AUTO_UNIT_PATHS'))
        template = source.split("<<'PY_REMOVAL'\n", 1)[1].split('\nPY_REMOVAL\n', 1)[0]
        function = source.split('write_client_upgrade_roster() {\n', 1)[1]
        producer = function.split("<<'PY'\n", 1)[1].split('\nPY\n', 1)[0]
        timer_path = 'etc/systemd/system/' + TIMER
        timer_bytes = (ROOT / 'packaging/systemd' / TIMER).read_bytes()
        with tempfile.TemporaryDirectory(prefix='b09-removal-roster-') as directory:
            stage, control = Path(directory) / 'stage', Path(directory) / 'control'
            control.mkdir()
            for name in names:
                path = stage / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(timer_bytes if name == timer_path else name.encode())
                path.chmod(0o644)
            for phase in ('preinst', 'postinst', 'prerm', 'postrm'):
                body = (template.replace('AEGIS_REMOVAL_HOOK', phase) if phase in ('prerm', 'postrm')
                        else 'EXPECTED = json.loads(AEGIS_INCOMING_ROSTER_JSON)\n')
                if phase == 'postinst':
                    body += 'INSTALL = AEGIS_RESUME_INSTALL_SHA256\n'
                (control / phase).write_text(body)
            with mock.patch.object(sys, 'argv', ['roster-qa', str(ROOT), str(stage), str(control), 'test-version']):
                exec(compile(producer, '<actual-build-time-roster-producer>', 'exec'), {})
            payloads = []
            for phase in ('prerm', 'postrm'):
                tree = ast.parse((control / phase).read_text())
                binding = [n.value for n in tree.body if isinstance(n, ast.Assign) and
                           any(isinstance(t, ast.Name) and t.id == 'EXPECTED' for t in n.targets)]
                self.assertEqual(len(binding), 1)
                payload = json.loads(ast.literal_eval(binding[0].args[0]))
                self.assertEqual(set(payload['files']), names)
                self.assertEqual(payload['files'][timer_path], {
                    'sha256': hashlib.sha256(timer_bytes).hexdigest(),
                    'mode': 0o644, 'retained_mode': 0o444})
                payloads.append(payload)
            self.assertEqual(payloads[0], payloads[1])


if __name__ == '__main__':
    unittest.main()
