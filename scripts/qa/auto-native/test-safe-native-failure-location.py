"""Prepared verification-only controls for actual bounded log admission/projection."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

CONTROLLER = None
TEST = 'profile_auto_transaction::durable::tests::durable_reentry_owned_bytes_and_mode_are_real'
SOURCE = 'aegis-client/src/profile_auto_transaction.rs'
SECRET_MARKER = 'SYNTHETIC_PRIVATE_MARKER_not_for_projection_9134'
HEADER = "thread '" + TEST + "' (73) panicked at " + SOURCE + ':471:9:\n'


class SafeNativeLocation(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='aegis-native-location-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.stderr = self.root / 'test-0.stderr'
        self.stdout = self.root / 'test-0.stdout'

    def write(self, path, data):
        path.write_bytes(data)
        path.chmod(0o600)

    def extract(self):
        return CONTROLLER.failure_location(self.root, 0, TEST)

    def projected(self, result):
        encoded = json.dumps(result, sort_keys=True)
        self.assertNotIn(SECRET_MARKER, encoded)
        self.assertNotIn("thread '", encoded)
        self.assertNotIn(str(self.root), encoded)
        self.assertNotIn('assertion', encoded)
        return encoded

    def test_actual_child_emission_projects_only_whitelist_location(self):
        # Real child/file I/O; synthetic Rust-shaped header is format data,
        # not claimed to be a real product panic or native test execution.
        payload = HEADER + SECRET_MARKER + '\nassertion left=synthetic right=synthetic\n'
        with self.stdout.open('xb') as out, self.stderr.open('xb') as err:
            process = subprocess.run([sys.executable, '-I', '-c',
                'import sys;sys.stderr.write(sys.argv[1]);sys.stderr.flush();raise SystemExit(1)', payload],
                stdin=subprocess.DEVNULL, stdout=out, stderr=err, timeout=5, check=False)
        self.stdout.chmod(0o600)
        self.stderr.chmod(0o600)
        self.assertEqual(process.returncode, 1)
        result = self.extract()
        self.assertEqual(result['source_location'],
            {'path': SOURCE, 'line': 471, 'column': 9, 'log_stream': 'stderr'})
        self.assertEqual(result['log_sha256']['stderr'], CONTROLLER.digest(self.stderr.read_bytes()))
        self.assertEqual(stat.S_IMODE(self.stderr.stat().st_mode), 0o600)
        self.projected(result)

    def test_same_descriptor_namespace_replacement_keeps_admitted_bytes(self):
        self.write(self.stderr, HEADER.encode())
        replacement = self.root / 'replacement'
        self.write(replacement, HEADER.replace(':471:', ':999:').encode())
        real_fstat = CONTROLLER.os.fstat
        fired = []
        inode = self.stderr.stat().st_ino
        def fstat_then_replace(fd):
            value = real_fstat(fd)
            if value.st_ino == inode and not fired:
                fired.append(True)
                os.replace(replacement, self.stderr)
            return value
        with mock.patch.object(CONTROLLER.os, 'fstat', side_effect=fstat_then_replace):
            result = self.extract()
        self.assertEqual(fired, [True])
        self.assertEqual(result['source_location']['line'], 471)
        self.assertIn(b':999:', self.stderr.read_bytes())
        self.projected(result)

    def test_hardlink_log_cannot_fallback_to_other_stream(self):
        self.write(self.stderr, HEADER.encode())
        os.link(self.stderr, self.root / 'alias')
        self.write(self.stdout, HEADER.encode())
        result = self.extract()
        self.assertNotIn('source_location', result)
        self.projected(result)

    def test_fifo_log_is_nonblocking_refusal(self):
        os.mkfifo(self.stderr, 0o600)
        self.write(self.stdout, HEADER.encode())
        result = self.extract()
        self.assertNotIn('source_location', result)
        self.projected(result)

    def test_symlink_log_refuses_without_source_claim(self):
        target = self.root / 'target'
        self.write(target, HEADER.encode())
        self.stderr.symlink_to(target)
        self.assertNotIn('source_location', self.extract())
        self.assertEqual(target.read_bytes(), HEADER.encode())

    def test_unknown_source_and_wrong_test_never_become_location(self):
        for header in (HEADER.replace(SOURCE, 'private/path/forbidden.rs'),
                       HEADER.replace(TEST, 'other::test'),
                       HEADER.replace(':471:9:', ':0:9:'),
                       HEADER.replace(SOURCE, '../' + SOURCE)):
            self.write(self.stderr, (header + SECRET_MARKER + '\n').encode())
            result = self.extract()
            self.assertNotIn('source_location', result)
            self.projected(result)

    def test_ambiguous_matching_headers_refuse(self):
        self.write(self.stderr, (HEADER + HEADER.replace(':471:', ':472:')).encode())
        self.assertNotIn('source_location', self.extract())

    def test_both_stream_matching_headers_are_globally_ambiguous(self):
        self.write(self.stderr, HEADER.encode())
        self.write(self.stdout, HEADER.encode())
        result = self.extract()
        self.assertNotIn('source_location', result)
        self.assertEqual(set(result['log_sha256']), {'stderr', 'stdout'})
        self.projected(result)

    def test_unknown_stdout_source_invalidates_valid_stderr_header(self):
        self.write(self.stderr, HEADER.encode())
        self.write(self.stdout, HEADER.replace(SOURCE, 'private/unknown.rs').encode())
        result = self.extract()
        self.assertNotIn('source_location', result)
        self.projected(result)

    def test_valid_stdout_fallback_requires_admitted_regular_logs(self):
        self.write(self.stderr, b'')
        self.write(self.stdout, (HEADER + SECRET_MARKER + '\n').encode())
        result = self.extract()
        self.assertEqual(result['source_location']['log_stream'], 'stdout')
        self.projected(result)

    def test_missing_logs_and_invalid_index_have_no_claim(self):
        self.assertNotIn('source_location', self.extract())
        self.write(self.stderr, HEADER.encode())
        for index in (True, -1, 39, '0'):
            result = CONTROLLER.failure_location(self.root, index, TEST)
            self.assertEqual(result, {'log_sha256': {}})

    def test_oversized_sparse_log_refuses_before_whole_read(self):
        with self.stderr.open('xb') as stream:
            stream.truncate(8 * 1024 * 1024 + 1)
        self.write(self.stdout, HEADER.encode())
        self.assertNotIn('source_location', self.extract())


def main():
    global CONTROLLER
    parser = argparse.ArgumentParser()
    parser.add_argument('--controller', type=Path, required=True)
    args, remaining = parser.parse_known_args()
    spec = importlib.util.spec_from_file_location('actual_native_failure_controller', args.controller)
    CONTROLLER = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(CONTROLLER)
    unittest.main(argv=[sys.argv[0], *remaining])


if __name__ == '__main__':
    main()
