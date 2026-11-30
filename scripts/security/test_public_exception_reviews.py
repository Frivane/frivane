#!/usr/bin/env python3
"""Synthetic exception governance; no real controls or owner data are changed."""
import contextlib
import copy
from datetime import datetime, timezone
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    'public_exception_reviews', Path(__file__).with_name('check-public-source-tree.py'))
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)
NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)


class ExceptionReviewTests(unittest.TestCase):
    def setUp(self):
        self.domain = 'approved.invalid-example.org'
        self.review = {'owner': 'synthetic-reviewer', 'expiry': '2031-01-01T00:00:00Z',
                       'reason': 'Synthetic fixture, never a production exception.'}
        self.data = {
            'schema': 'aegis-public-tree-exceptions/2', 'approved_ipv4': ['9.9.9.9'],
            'binary_files': {'assets/inert.bin': 'a' * 64},
            'fixture_files': {'fixture.txt': {'sha256': 'b' * 64, 'classes': ['private-key-form']}},
            'vendored_roots': {'third_party/inert': 'c' * 64},
        }
        self.data['reviews'] = {name: {key: dict(self.review, reason='Isolated %s fixture for %s; not a production exception.' % (name, key)) for key in entries}
                                for name, entries in self.data.items() if name in GATE.EXCEPTION_SECTIONS}
        self.data['reviews']['approved_domains'] = {self.domain: dict(self.review, reason='Documentation domain is used only by the isolated governance fixture.')}

    def validate(self):
        return GATE._exceptions(self.data, [self.domain], now=NOW)

    def refused(self):
        with self.assertRaises(GATE.GateError) as error:
            self.validate()
        self.assertEqual(str(error.exception), 'invalid-reviewed-exceptions')

    def test_exact_complete_reviews_pass_all_five_sections(self):
        result = self.validate()
        self.assertEqual(result[0], {'9.9.9.9'})
        self.assertEqual(result[1], self.data['binary_files'])

    def test_missing_reviews_legacy_schema_and_extra_scope_refuse(self):
        good = copy.deepcopy(self.data)
        del self.data['reviews']
        self.refused()
        self.data = copy.deepcopy(good)
        self.data['schema'] = 'aegis-public-tree-exceptions/1'
        self.refused()
        self.data = good
        self.data['reviews']['unknown'] = {}
        self.refused()

    def test_each_exception_needs_its_own_review_without_unused_records(self):
        for section in self.data['reviews']:
            old = copy.deepcopy(self.data['reviews'][section])
            self.data['reviews'][section] = {}
            self.refused()
            self.data['reviews'][section] = {**old, 'unlisted': dict(self.review)}
            self.refused()
            self.data['reviews'][section] = old

    def test_owner_reason_expiry_required_for_each_section(self):
        for entries in self.data['reviews'].values():
            key = next(iter(entries))
            for field in ('owner', 'expiry', 'reason'):
                for value in (None, '', '   ', 42):
                    entries[key] = {**self.review, field: value}
                    self.refused()
                entries[key] = {k: v for k, v in self.review.items() if k != field}
                self.refused()
            entries[key] = dict(self.review)

    def test_expiry_is_strict_utc_valid_and_future(self):
        for value in ('2029-01-01T00:00:00Z', '2030-01-01T00:00:00Z',
                      '2031-01-01', '2031-02-30T00:00:00Z',
                      '2031-01-01T00:00:00', '2031-01-01T00:00:00+00:00'):
            self.data['reviews']['approved_domains'][self.domain]['expiry'] = value
            self.refused()

    def test_metadata_schema_requires_owner_expiry_reason(self):
        schema = json.loads((Path(__file__).parent / 'public-export-controls/reviewed-exceptions.schema.json').read_text())
        self.assertEqual(set(schema['$defs']['review']['required']), {'owner', 'expiry', 'reason'})
        self.assertEqual(set(schema['properties']['reviews']['required']), GATE.REVIEW_SECTIONS)

    def test_cli_domain_allowlist_cannot_bypass_missing_metadata(self):
        with tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir())) as tmp:
            root = Path(tmp)
            tree = root / 'candidate'
            tree.mkdir()
            (tree / 'README.md').write_text('https://' + self.domain + '/fixture')
            manifest, denylist, domains = (root / n for n in ('manifest.json', 'denylist.json', 'domains.json'))
            manifest.write_text('["README.md"]')
            denylist.write_text('["INVALID_PRIVATE_MARKER"]')
            domains.write_text(json.dumps([self.domain]))
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                rc = GATE.main(['--tree', str(tree), '--manifest-file', str(manifest),
                                '--denylist-file', str(denylist), '--approved-domains-file', str(domains)])
            self.assertEqual(rc, 2)
            self.assertIn('invalid-reviewed-exceptions', out.getvalue())
            self.assertNotIn(str(root), out.getvalue())
            self.assertNotIn(self.domain, out.getvalue())


if __name__ == '__main__':
    unittest.main()
