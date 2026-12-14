"""Validate laboratory receipts without namespaces, Cargo or a media session."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / 'scripts/qa/webrtc-rootless-candidates.sh').read_text()
FUNCTION = re.search(r'^emit_candidate_receipt\(\) \{\n.*?^\}', SOURCE, re.M | re.S)[0]
MARKER = 'ICE_GATHER role=client host_candidates=1 media_qualified=false\n'
PREFIX = 'test sfu_host_candidates_tests::media_publisher_gathers_host_candidates_on_owned_interface ... '
SUMMARY = 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 169 filtered out\n'


class CandidateReceipt(unittest.TestCase):
    def run_receipt(self, text, code=0):
        with tempfile.TemporaryDirectory() as temporary:
            log = Path(temporary) / 'probe.log'
            log.write_text(text)
            return subprocess.run(
                ['bash', '-c', FUNCTION + '\nemit_candidate_receipt "$1" "$2" "$3"',
                 'receipt-test', 'client', str(log), str(code)],
                capture_output=True, text=True, timeout=10)

    def test_plain_and_libtest_prefixed_marker_emit_only_public_receipt(self):
        for prefix in ('', PREFIX):
            with self.subTest(prefix=bool(prefix)):
                result = self.run_receipt('SDP_PRIVATE_CANARY\n' + prefix + MARKER + SUMMARY)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, MARKER)

    def test_missing_duplicated_foreign_or_failed_test_is_not_a_receipt(self):
        cases = (
            (MARKER, 0),
            (SUMMARY, 0),
            (MARKER + MARKER + SUMMARY, 0),
            (MARKER.replace('client', 'intermediary') + SUMMARY, 0),
            (MARKER.replace('host_candidates=1', 'host_candidates=0') + SUMMARY, 0),
            (MARKER + SUMMARY.replace('1 passed', '0 passed'), 0),
            (MARKER + SUMMARY, 1),
            ('foreign-prefix ' + MARKER + SUMMARY, 0),
        )
        for text, code in cases:
            with self.subTest(text=text, code=code):
                result = self.run_receipt(text, code)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')


if __name__ == '__main__':
    unittest.main()
