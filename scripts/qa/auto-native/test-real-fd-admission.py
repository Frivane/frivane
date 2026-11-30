#!/usr/bin/env python3
"""Real local descriptor admission controls; no subprocess/native activation."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

CONTROLLER = None
LIMIT = 536870912
FIELDS = {'schema', 'descriptor_fstat_observed', 'is_regular', 'size_bytes',
          'link_count', 'limit_bytes', 'regular_gate_would_admit'}

class RealFDAdmission(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='aegis-real-fd-')
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()
        self.payload = self.root / 'private-input'
        self.receipt = self.root / 'private-admission.json'

    def record(self, regular, size, links, admits):
        value = json.loads(self.receipt.read_text())
        self.assertEqual(set(value), FIELDS)
        self.assertTrue(all(type(v) in (int, bool) for v in value.values()))
        self.assertEqual(value, {'schema': 1, 'descriptor_fstat_observed': True,
            'is_regular': regular, 'size_bytes': size, 'link_count': links,
            'limit_bytes': LIMIT, 'regular_gate_would_admit': admits})
        self.assertEqual(stat.S_IMODE(self.receipt.stat().st_mode), 0o600)
        self.assertNotIn(str(self.root), self.receipt.read_text())
        return value

    def test_normal_real_fd_numeric_private_receipt(self):
        expected = b'actual local descriptor bytes\x00\xff'
        self.payload.write_bytes(expected)
        self.assertEqual(CONTROLLER.regular(self.payload, LIMIT, self.receipt), expected)
        self.record(True, len(expected), 1, True)

    def test_real_sparse_oversize_refuses_before_read(self):
        with self.payload.open('xb') as file:
            file.truncate(LIMIT + 1)
        self.assertEqual(self.payload.stat().st_size, 536870913)
        with self.assertRaisesRegex(RuntimeError, '^input_admission$'):
            CONTROLLER.regular(self.payload, LIMIT, self.receipt)
        self.record(True, LIMIT + 1, 1, False)

    def test_actual_hardlink_two_refuses(self):
        self.payload.write_bytes(b'linked actual bytes')
        os.link(self.payload, self.root / 'second-name')
        with self.assertRaisesRegex(RuntimeError, '^input_admission$'):
            CONTROLLER.regular(self.payload, LIMIT, self.receipt)
        self.record(True, self.payload.stat().st_size, 2, False)

    def test_actual_fifo_nonblocking_fstat_refuses(self):
        os.mkfifo(self.payload, 0o600)
        with self.assertRaisesRegex(RuntimeError, '^input_admission$'):
            CONTROLLER.regular(self.payload, LIMIT, self.receipt)
        self.record(False, 0, 1, False)

    def test_real_symlink_nofollow_refuses_without_receipt(self):
        target = self.root / 'target'
        target.write_bytes(b'real symlink target')
        self.payload.symlink_to(target)
        with self.assertRaises(OSError):
            CONTROLLER.regular(self.payload, LIMIT, self.receipt)
        self.assertFalse(self.receipt.exists())
        self.assertEqual(target.read_bytes(), b'real symlink target')

    def test_namespace_swap_after_actual_fstat_reads_original_fd(self):
        original = b'original held descriptor'
        substitute = b'different namespace entry'
        self.payload.write_bytes(original)
        replacement = self.root / 'replacement'
        replacement.write_bytes(substitute)
        original_inode = self.payload.stat().st_ino
        real_save = CONTROLLER.save
        called = []
        def save_then_replace(path, value):
            # Sole narrow seam: real receipt write follows the controller's real
            # fstat, then an actual rename substitutes the path before FD read.
            real_save(path, value)
            called.append(value.copy())
            os.replace(replacement, self.payload)
        with mock.patch.object(CONTROLLER, 'save', side_effect=save_then_replace):
            result = CONTROLLER.regular(self.payload, LIMIT, self.receipt)
        self.assertEqual(len(called), 1)
        self.assertNotEqual(self.payload.stat().st_ino, original_inode)
        self.assertEqual(self.payload.read_bytes(), substitute)
        self.assertEqual(result, original)
        self.record(True, len(original), 1, True)

    def test_existing_receipt_cannot_overwrite_and_refuses_before_fd_read(self):
        self.payload.write_bytes(b'actual unconsumed input')
        sentinel = b'private pre-existing receipt\n'
        self.receipt.write_bytes(sentinel)
        self.receipt.chmod(0o600)
        # Real O_EXCL fails at receipt publication. The actual source orders
        # this publication before its stream.read; no read stub is installed.
        with self.assertRaises(FileExistsError):
            CONTROLLER.regular(self.payload, LIMIT, self.receipt)
        self.assertEqual(self.receipt.read_bytes(), sentinel)
        self.assertEqual(stat.S_IMODE(self.receipt.stat().st_mode), 0o600)


def main():
    global CONTROLLER
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--controller', type=Path,
        default=Path(__file__).resolve().parents[2] / 'security/run-installer-auto-native-ci.py')
    args, remaining = parser.parse_known_args()
    path = args.controller.resolve(strict=True)
    spec = importlib.util.spec_from_file_location('actual_auto_fd_controller', path)
    CONTROLLER = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(CONTROLLER)
    unittest.main(argv=[sys.argv[0], *remaining])

if __name__ == '__main__':
    main()
