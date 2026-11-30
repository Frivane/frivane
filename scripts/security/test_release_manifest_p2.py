#!/usr/bin/env python3
"""P2 regression contracts: private synthetic controls, CI wiring and exact pin."""
import ast
import contextlib
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SEC = ROOT / 'scripts/security'
spec = importlib.util.spec_from_file_location('manifest_p2_scanner', SEC / 'check-public-source-tree.py')
GATE = importlib.util.module_from_spec(spec); spec.loader.exec_module(GATE)
NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)


class ReleaseManifestP2(unittest.TestCase):
    def data(self):
        return {'schema': 'aegis-public-tree-exceptions/2', 'approved_ipv4': ['9.9.9.9'],
                'binary_files': {}, 'fixture_files': {}, 'vendored_roots': {},
                'reviews': {'approved_ipv4': {'9.9.9.9': {
                    'owner': 'synthetic-reviewer', 'expiry': '2030-06-01T00:00:00Z',
                    'reason': 'Resolver address appears only in the isolated packet fixture.'}},
                    'approved_domains': {}, 'binary_files': {}, 'fixture_files': {}, 'vendored_roots': {}}}

    def refused(self, data):
        with self.assertRaisesRegex(GATE.GateError, '^invalid-reviewed-exceptions$'):
            GATE._exceptions(data, now=NOW)

    def test_duplicate_json_keys_at_every_depth_refuse(self):
        good = self.data(); raw = json.dumps(good)
        review = good['reviews']['approved_ipv4']['9.9.9.9']
        expired = dict(review, expiry='2000-01-01T00:00:00Z')
        duplicate = [raw.replace('{', '{"schema":"aegis-public-tree-exceptions/1",', 1),
                     raw.replace('"expiry": "2030-06-01T00:00:00Z"',
                                 '"expiry":"2000-01-01T00:00:00Z","expiry":"2030-06-01T00:00:00Z"'),
                     raw.replace('"approved_domains": {}', '"approved_domains":{},"approved_domains":{}'),
                     raw.replace('"9.9.9.9": ' + json.dumps(review),
                                 '"9.9.9.9":' + json.dumps(expired) + ',"9.9.9.9":' + json.dumps(review))]
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp).resolve() / 'controls.json'
            for text in duplicate:
                with self.subTest(text_sha=hashlib.sha256(text.encode()).hexdigest()):
                    path.write_text(text)
                    with self.assertRaisesRegex(GATE.GateError, '^invalid-reviewed-exceptions$'):
                        GATE._read_object(str(path), 'reviewed-exceptions')

    def test_duplicate_review_cli_refuses_before_scan_without_echo(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve(); tree = root / 'candidate'; tree.mkdir()
            (tree / 'README.md').write_text('Inert content, no approved exceptions used.')
            manifest, deny, control = (root / name for name in ('manifest.json', 'deny.json', 'reviews.json'))
            manifest.write_text('["README.md"]'); deny.write_text('["PRIVATE_P2_MARKER"]')
            data = self.data(); data['approved_ipv4'] = []; data['reviews']['approved_ipv4'] = {}
            text = json.dumps(data).replace('"approved_domains": {}', '"approved_domains":{},"approved_domains":{}')
            control.write_text(text); output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                rc = GATE.main(['--tree', str(tree), '--manifest-file', str(manifest),
                                '--denylist-file', str(deny), '--reviewed-exceptions-file', str(control)])
            self.assertEqual(rc, 2)
            report = json.loads(output.getvalue()); self.assertEqual(report['checked_files'], 0)
            self.assertEqual({r['class'] for r in report['findings']}, {'invalid-reviewed-exceptions'})
            for hidden in (str(root), 'PRIVATE_P2_MARKER', text): self.assertNotIn(hidden, output.getvalue())

    def test_expiry_has_a_365_day_upper_bound(self):
        data = self.data(); review = data['reviews']['approved_ipv4']['9.9.9.9']
        review['expiry'] = (NOW + timedelta(days=365)).strftime('%Y-%m-%dT%H:%M:%SZ')
        self.assertEqual(GATE._exceptions(data, now=NOW)[0], {'9.9.9.9'})
        for expiry in ('2031-01-01T00:00:01Z', '9999-12-31T00:00:00Z'):
            review['expiry'] = expiry; self.refused(data)

    def test_blank_short_and_placeholder_reasons_refuse(self):
        for reason in ('', '   ', 'ok', 'TODO', 'TBD', 'N/A', 'approved',
                       'Approved for public export.', 'Reviewed exception for this selector.',
                       'Temporary exception pending review.'):
            with self.subTest(reason=reason):
                data = self.data(); data['reviews']['approved_ipv4']['9.9.9.9']['reason'] = reason
                self.refused(data)

    def test_one_blanket_reason_cannot_cover_multiple_sections(self):
        for reason in ('Resolver address appears only in the isolated packet fixture.',
                       '  RESOLVER  address appears only in the isolated packet fixture.  '):
            data = self.data(); data['binary_files'] = {'assets/inert.bin': 'a' * 64}
            record = copy.deepcopy(data['reviews']['approved_ipv4']['9.9.9.9']); record['reason'] = reason.strip()
            data['reviews']['binary_files'] = {'assets/inert.bin': record}
            self.refused(data)

    def test_public_workflow_runs_governance_manifest_and_p2_tests(self):
        text = (ROOT / '.github/workflows/public-source-boundary.yml').read_text()
        inert = text.split('  inert-fixtures:', 1)[1]
        for test in ('scripts/security/test_public_exception_reviews.py',
                     'scripts/qa/test_release_evidence_manifest.py',
                     'scripts/security/test_release_manifest_p2.py'):
            self.assertIn('python3 -I -B ' + test, inert)
        self.assertNotIn('  reviewed-candidate:',text)


    def test_wired_legacy_schema_contract_does_not_convert_controls(self):
        syntax = ast.parse((SEC / 'test_public_source_tree.py').read_text())
        method = next((node for node in ast.walk(syntax) if isinstance(node, ast.FunctionDef)
                       and node.name == 'test_legacy_v1_controls_refuse_before_scanning_without_conversion'), None)
        self.assertIsNotNone(method, 'wired suite needs a real schema /1 rejection case')
        calls = [node.func.id for node in ast.walk(method) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)]
        self.assertNotIn('synthetic_reviews', calls)

    def test_synthetic_fixture_pin_is_enforced_without_private_owner_controls(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve();tree=root/'candidate';tree.mkdir()
            fixture=tree/'fixture.txt'
            fixture.write_text('-----BEGIN ' + 'PRIVATE KEY-----' + '\nsynthetic-only')
            digest=hashlib.sha256(fixture.read_bytes()).hexdigest()
            manifest=root/'manifest.json';manifest.write_text('["fixture.txt"]')
            denylist=root/'deny.json';denylist.write_text('["SYNTHETIC_PRIVATE_MARKER"]')
            review={'owner':'synthetic-reviewer',
                'expiry':(datetime.now(timezone.utc)+timedelta(days=30)).strftime('%Y-%m-%dT%H:%M:%SZ'),
                'reason':'Generated private-key syntax is an inert fixture, not a signing key.'}
            data={'schema':'aegis-public-tree-exceptions/2','approved_ipv4':[],
                'binary_files':{},'vendored_roots':{},
                'fixture_files':{'fixture.txt':{'sha256':digest,'classes':['private-key-form']}},
                'reviews':{'approved_ipv4':{},'approved_domains':{},'binary_files':{},
                    'vendored_roots':{},'fixture_files':{'fixture.txt':review}}}
            controls=root/'controls.json';controls.write_text(json.dumps(data))
            _,code=GATE.check_tree(str(tree),str(manifest),str(denylist),exceptions_file=str(controls))
            self.assertEqual(code,0)
            fixture.write_text(fixture.read_text()+'changed')
            _,code=GATE.check_tree(str(tree),str(manifest),str(denylist),exceptions_file=str(controls))
            self.assertNotEqual(code,0)



if __name__ == '__main__': unittest.main()
