"""Holder identity from /proc/locks ignores the seq_file position."""
import importlib.util
import os
from pathlib import Path
import unittest
from types import SimpleNamespace
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
MONITOR = ROOT / 'scripts/lib/aegis_auto_foreign_monitor.py'


def load_monitor():
    spec = importlib.util.spec_from_file_location(
        'aegis_holder_identity_monitor', MONITOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class AssessmentHolderIdentity(unittest.TestCase):
    def test_presentation_ordinal_and_repeated_row_are_not_a_new_holder(self):
        monitor = load_monitor()
        identity = SimpleNamespace(st_dev=os.makedev(0xfc, 0), st_ino=99)
        same = (
            b'4: FLOCK ADVISORY WRITE 4242 fc:00:99 0 EOF\n',
            b'1: POSIX ADVISORY WRITE 7 00:01:2 0 EOF\n'
            b'80: FLOCK ADVISORY WRITE 4242 fc:00:99 0 EOF\n',
            b'4: FLOCK ADVISORY WRITE 4242 fc:00:99 0 EOF\n'
            b'9: FLOCK ADVISORY WRITE 4242 fc:00:99 0 EOF\n',
        )
        changed = b'3: FLOCK ADVISORY WRITE 9999 fc:00:99 0 EOF\n'
        two = (
            b'4: FLOCK ADVISORY WRITE 4242 fc:00:99 0 EOF\n'
            b'5: FLOCK ADVISORY WRITE 7 fc:00:99 0 EOF\n'
        )
        chunks = [same[0], same[1], same[2], same[0], changed, changed, two, two]
        original = Path.read_bytes

        def read_bytes(path, *args, **kwargs):
            if str(path) == '/proc/locks':
                self.assertTrue(chunks, 'extra /proc/locks read')
                return chunks.pop(0)
            return original(path, *args, **kwargs)

        with mock.patch.object(Path, 'read_bytes', read_bytes):
            first = monitor._assessment_holder_rows(identity)
            second = monitor._assessment_holder_rows(identity)
            other = monitor._assessment_holder_rows(identity)
            both = monitor._assessment_holder_rows(identity)
        self.assertEqual(chunks, [])
        self.assertEqual(first, second)
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0][1:4], ['FLOCK', 'ADVISORY', 'WRITE'])
        self.assertEqual(first[0][4], '4242')
        self.assertEqual(first[0][5], 'fc:00:99')
        self.assertEqual(first[0][6:], ['0', 'EOF'])
        self.assertEqual(other[0][4], '9999')
        self.assertNotEqual(other, first)
        self.assertEqual(len(both), 2)
        self.assertEqual({row[4] for row in both}, {'7', '4242'})


if __name__ == '__main__':
    unittest.main()
