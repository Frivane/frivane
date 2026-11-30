"""F84: exercise public verifier with inert data, never private release inputs."""
import base64
import contextlib
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location(
    'b09_next3_public_gate', Path(__file__).with_name('check-public-source-tree.py'))
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)
MARKER = 'INVALID_PRIVATE_NEXT3_FIXTURE_VALUE'


class DecoderRefusalTests(unittest.TestCase):
    def verify(self, raw):
        with tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir())) as temporary:
            root = Path(temporary)
            tree = root / 'candidate'
            tree.mkdir()
            (tree / 'README.md').write_bytes(raw)
            manifest, denylist = root / 'manifest.json', root / 'denylist.json'
            manifest.write_text(json.dumps(['README.md']))
            denylist.write_text(json.dumps([MARKER]))
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                code = GATE.main(['--tree', str(tree), '--manifest-file', str(manifest),
                                  '--denylist-file', str(denylist)])
            self.assertNotIn(str(root), output.getvalue())
            self.assertNotIn(MARKER, output.getvalue())
            return code, json.loads(output.getvalue())

    def assert_incomplete_refused(self, raw, message):
        code, result = self.verify(raw)
        self.assertNotEqual(code, 0, message)
        self.assertIn('unreadable-compressed-binary',
                      {item['class'] for item in result['findings']})

    def test_base64_depth_refuses_at_real_entrypoint(self):
        raw = gzip.compress((MARKER * 20).encode(), mtime=0)
        for _ in range(5):
            raw = base64.b64encode(raw)
        self.assertIn('base64-unreadable-or-oversized',
                      GATE._fleet_boundary.classes(raw, [MARKER]))
        self.assert_incomplete_refused(raw, 'F84 public gate accepted incomplete base64-depth scan')

    def test_base64_byte_budget_refuses_at_real_entrypoint(self):
        raw = base64.b64encode(gzip.compress((MARKER * 20).encode(), mtime=0))
        with mock.patch.object(GATE._fleet_boundary, 'MAX_BASE64_BYTES', 2):
            self.assertIn('base64-unreadable-or-oversized',
                          GATE._fleet_boundary.classes(raw, [MARKER]))
            self.assert_incomplete_refused(raw, 'F84 public gate accepted incomplete base64-size scan')

    def test_nested_gzip_decoder_refusal_is_not_discarded(self):
        # Fault injection at the already decoded classifier boundary, not a
        # claim to reproduce a gzip-library fault on this host.
        with mock.patch.object(GATE._fleet_boundary, 'classes',
                               return_value={'gzip-unreadable-or-oversized'}):
            self.assert_incomplete_refused(b'Inert ordinary text.\n',
                                           'F84 public gate discarded gzip decoder refusal')

    def test_existing_zip_decoder_refusal_stays_refused(self):
        with mock.patch.object(GATE._fleet_boundary, 'classes',
                               return_value={'zip-unreadable-or-oversized'}):
            self.assert_incomplete_refused(b'Inert ordinary text.\n', 'ZIP refusal regressed')

    def test_completed_decode_still_finds_forbidden_value(self):
        raw = base64.b64encode(gzip.compress((MARKER * 20).encode(), mtime=0))
        code, result = self.verify(raw)
        self.assertNotEqual(code, 0)
        self.assertIn('denylist-content-match', {item['class'] for item in result['findings']})

    def test_clean_text_and_completed_encoding_remain_accepted(self):
        for raw in (b'Inert clean text.\n',
                    base64.b64encode(gzip.compress(b'Inert clean text.\n', mtime=0))):
            with self.subTest(encoded=raw.startswith(b'H4')):
                code, result = self.verify(raw)
                self.assertEqual(code, 0)
                self.assertEqual(result['status'], 'PASS')
                self.assertEqual(result['findings'], [])


if __name__ == '__main__':
    unittest.main()
