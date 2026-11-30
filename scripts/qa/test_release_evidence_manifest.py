#!/usr/bin/env python3
"""Synthetic release receipts only; no network, installed state or real GO."""
import contextlib
import copy
from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    'release_evidence', Path(__file__).with_name('check-release-evidence-manifest.py'))
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)
NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)
CANDIDATE = 'a' * 40
DIGEST = hashlib.sha256(b'synthetic artifact').hexdigest()


class ReleaseEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir()))
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.receipt = self.root / 'receipt.json'
        self.receipt.write_bytes(b'{"synthetic":true}\n')
        self.manifest = self.root / 'manifest.json'
        self.data = {
            'schema': 'aegis-release-evidence/1',
            'roadmap_snapshot_sha': 'b' * 40,
            'gates': [{
                'gate_id': gate_id, 'gate_class': gate_class, 'status': 'pass',
                'candidate_sha': CANDIDATE,
                'artifact_digests': [{'name': 'client', 'sha256': DIGEST}],
                'evidence': [{'path': 'receipt.json',
                              'sha256': hashlib.sha256(self.receipt.read_bytes()).hexdigest()}],
                'reviewer': 'synthetic-reviewer', 'review_time': '2029-12-31T23:00:00Z',
                'exceptions': [], 'note': 'Synthetic, not a release approval.',
            } for gate_id, gate_class in GATE.GATE_CLASSES.items()],
        }

    def run_gate(self, data=None, candidate=CANDIDATE, extra=()):
        self.manifest.write_text(json.dumps(self.data if data is None else data))
        output = io.StringIO()
        with patch.object(GATE, 'utc_now', return_value=NOW), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            rc = GATE.main(['--manifest', str(self.manifest), '--root', str(self.root),
                            '--candidate', candidate, *extra])
        return rc, json.loads(output.getvalue())

    def refused(self, code):
        rc, result = self.run_gate()
        self.assertNotEqual(rc, 0)
        self.assertEqual(result['status'], 'FAIL')
        self.assertIn(code, {x['class'] for x in result['findings']})
        self.assertIs(result['owner_go'], False)

    def test_complete_set_passes_without_claiming_owner_go(self):
        rc, result = self.run_gate()
        self.assertEqual(rc, 0)
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(result['checked_gates'], 15)
        self.assertIs(result['owner_go'], False)

    def test_all_non_terminal_statuses_refuse_including_business(self):
        for status in ('open', 'blocked-owner'):
            for index in (0, 11, 12, 13, 14):
                with self.subTest(status=status, index=index):
                    self.data['gates'][index]['status'] = status
                    self.refused('gate-not-accepted')
                    self.data['gates'][index]['status'] = 'pass'

    def test_missing_and_empty_evidence_refuse(self):
        self.data['gates'][0]['evidence'] = []
        self.refused('missing-evidence')
        del self.data['gates'][0]['evidence']
        self.refused('invalid-gate')

    def test_candidate_null_mixed_and_wrong_cli_refuse(self):
        for candidate in (None, 'c' * 40):
            self.data['gates'][0]['candidate_sha'] = candidate
            self.refused('candidate-mismatch')
        self.assertNotEqual(self.run_gate(candidate='d' * 40)[0], 0)
        self.assertNotEqual(self.run_gate(candidate='short')[0], 0)

    def test_waiver_needs_owner_reason_unexpired_utc_and_evidence(self):
        gate = self.data['gates'][11]
        gate['status'] = 'waived'
        self.refused('waiver-required')
        good = {'owner': 'synthetic-owner', 'expiry': '2030-01-02T00:00:00Z',
                'reason': 'Synthetic time-limited business waiver.'}
        gate['exceptions'] = [good]
        self.assertEqual(self.run_gate()[0], 0)
        for field, values in {
            'owner': [None, '', '  '], 'reason': ['', None],
            'expiry': ['2029-12-31T23:59:59Z', '2030-01-01T00:00:00Z',
                       '2030-01-02', '2030-02-30T00:00:00Z', '2030-01-02T00:00:00'],
        }.items():
            for value in values:
                gate['exceptions'] = [{**good, field: value}]
                self.refused('invalid-exception')
        gate['exceptions'] = [good]
        gate['evidence'] = []
        self.refused('missing-evidence')

    def test_expired_exception_also_refuses_pass_gate(self):
        self.data['gates'][0]['exceptions'] = [
            {'owner': 'synthetic-owner', 'expiry': '2000-01-01T00:00:00Z', 'reason': 'Expired.'}]
        self.refused('invalid-exception')

    def test_artifacts_and_reviewer_are_mandatory(self):
        gate = self.data['gates'][0]
        for field, value, code in (
            ('artifact_digests', [], 'missing-artifacts'),
            ('artifact_digests', [{'name': 'x', 'sha256': 'bad'}], 'invalid-artifact'),
            ('reviewer', None, 'missing-review'),
            ('review_time', None, 'missing-review'),
            ('review_time', '2031-01-01T00:00:00Z', 'invalid-review-time'),
        ):
            old = gate[field]
            gate[field] = value
            self.refused(code)
            gate[field] = old

    def test_missing_duplicate_unknown_and_reclassified_gates_refuse(self):
        good = copy.deepcopy(self.data)
        self.data['gates'].pop()
        self.refused('gate-roster-mismatch')
        self.data = copy.deepcopy(good)
        self.data['gates'][-1] = copy.deepcopy(self.data['gates'][0])
        self.refused('gate-roster-mismatch')
        self.data = copy.deepcopy(good)
        self.data['gates'][0]['gate_id'] = 'B-99'
        self.refused('gate-roster-mismatch')
        self.data = good
        self.data['gates'][11]['gate_class'] = 'security'
        self.refused('gate-class-mismatch')

    def test_b15_omission_and_reclass_refuse_without_accepting_android(self):
        saved = copy.deepcopy(self.data)
        self.data['gates'] = [row for row in self.data['gates'] if row['gate_id'] != 'B-15']
        self.refused('gate-roster-mismatch')
        self.data = saved
        row = next(item for item in self.data['gates'] if item['gate_id'] == 'B-15')
        self.assertEqual(row['gate_class'], 'security')
        row['gate_class'] = 'operational'
        self.refused('gate-class-mismatch')
        row['gate_class'] = 'security'
        row['status'] = 'open'
        self.refused('gate-not-accepted')

    def test_hash_missing_file_and_changed_bytes_refuse(self):
        self.receipt.write_bytes(b'changed')
        self.refused('evidence-digest-mismatch')
        self.receipt.write_bytes(b'')
        self.data['gates'][0]['evidence'][0]['sha256'] = hashlib.sha256(b'').hexdigest()
        self.refused('unreadable-evidence')
        self.receipt.unlink()
        self.refused('unreadable-evidence')

    def test_uri_requires_local_mirror_and_never_fetches(self):
        evidence = self.data['gates'][0]['evidence'][0]
        evidence['uri'] = 'https://example.invalid/synthetic-receipt'
        self.assertEqual(self.run_gate()[0], 0)
        del evidence['path']
        self.refused('invalid-evidence')

    def test_unsafe_path_symlink_leaf_and_ancestor_refuse(self):
        evidence = self.data['gates'][0]['evidence'][0]
        for name in ('../receipt.json', '/receipt.json', './receipt.json',
                     'x//receipt.json', '.git/HEAD', 'file\\name'):
            evidence['path'] = name
            self.refused('invalid-evidence')
        (self.root / 'link').symlink_to(self.receipt)
        evidence['path'] = 'link'
        self.refused('unreadable-evidence')
        (self.root / 'alias').symlink_to(self.root, target_is_directory=True)
        evidence['path'] = 'alias/receipt.json'
        self.refused('unreadable-evidence')

    def test_conflicting_artifact_hashes_refuse(self):
        self.data['gates'][1]['artifact_digests'][0]['sha256'] = 'e' * 64
        self.refused('artifact-digest-conflict')

    def test_json_duplicate_keys_and_invalid_cli_are_opaque(self):
        self.manifest.write_text('{"schema":1,"schema":2}')
        for args in (
            ['--manifest', str(self.manifest), '--candidate', CANDIDATE],
            ['--candidate', 'INVALID_PRIVATE_MARKER'], ['--INVALID_PRIVATE_MARKER'],
        ):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                rc = GATE.main(args)
            self.assertEqual(rc, 2)
            self.assertNotIn('INVALID_PRIVATE_MARKER', out.getvalue())
            self.assertNotIn(str(self.root), out.getvalue())

    def test_bounded_evidence_and_manifest_reads(self):
        with patch.object(GATE, 'MAX_EVIDENCE_BYTES', 2):
            self.refused('unreadable-evidence')
        with patch.object(GATE, 'MAX_MANIFEST_BYTES', 2):
            self.refused('invalid-manifest')

    def test_fifo_and_file_mutation_during_read_refuse(self):
        fifo = self.root / 'fifo'
        os.mkfifo(fifo)
        self.data['gates'][0]['evidence'][0]['path'] = 'fifo'
        self.refused('unreadable-evidence')
        self.data['gates'][0]['evidence'][0]['path'] = 'receipt.json'
        real_read = os.read
        changed = False
        def mutate(fd, count):
            nonlocal changed
            raw = real_read(fd, count)
            if not changed and raw == self.receipt.read_bytes():
                changed = True
                self.receipt.write_bytes(b'changed during read')
            return raw
        with patch.object(GATE.os, 'read', side_effect=mutate):
            self.refused('unreadable-evidence')

    def test_non_regular_or_symlink_manifest_refuses(self):
        out = io.StringIO()
        alias = self.root / 'alias.json'
        alias.symlink_to(self.manifest)
        self.manifest.write_text(json.dumps(self.data))
        for name in (str(alias), str(self.root)):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                self.assertEqual(GATE.main(['--manifest', name, '--candidate', CANDIDATE]), 2)
        self.assertNotIn(str(self.root), out.getvalue())

    def test_synthetic_open_manifest_never_means_release_acceptance(self):
        data=copy.deepcopy(self.data)
        for row in data['gates']:
            row['status']='open'
            row['candidate_sha']=None
            row['evidence']=[]
        self.assertEqual({row['status'] for row in data['gates']},{'open'})
        self.assertNotEqual(self.run_gate(data)[0],0)


    def test_public_schema_roster_matches_validator(self):
        root = Path(__file__).resolve().parents[2]
        schema = json.loads((root / 'docs/operations/release-evidence-manifest.schema.json').read_text())
        properties = schema['$defs']['gate']['properties']
        self.assertEqual(set(properties), GATE.FIELDS)
        self.assertEqual(set(properties['gate_id']['enum']), set(GATE.GATE_CLASSES))
        self.assertEqual(set(schema['$defs']['gate']['required']), GATE.FIELDS)


    def test_real_cli_synthetic_green(self):
        self.manifest.write_text(json.dumps(self.data))
        # The real clock precedes these fixture review dates; use a past date
        # here, rather than adding a production CLI clock override.
        for row in self.data['gates']:
            row['review_time'] = '2020-01-01T00:00:00Z'
        self.manifest.write_text(json.dumps(self.data))
        result = subprocess.run([sys.executable, '-I', '-B', str(Path(GATE.__file__)),
                                 '--manifest', str(self.manifest), '--root', str(self.root),
                                 '--candidate', CANDIDATE], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout)


if __name__ == '__main__':
    unittest.main()
