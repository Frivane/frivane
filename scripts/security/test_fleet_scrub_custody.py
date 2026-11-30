#!/usr/bin/env python3
"""Synthetic indexed-file IO only; never read the private fleet controls."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location('fleet_custody', Path(__file__).with_name('check-fleet-scrub.py'))
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)


class TrackedCustodyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir()))
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.tree = self.root / 'tree'
        self.tree.mkdir()
        self.file = self.tree / 'source'
        self.file.write_bytes(b'clean synthetic fixture\n')

    def categories(self, names):
        result = GATE.scan(self.tree, names)
        self.assertTrue(all(set(r) == {'file_index', 'class'} for r in result))
        return {r['class'] for r in result}

    def test_regular_and_empty_files_pass(self):
        (self.tree / 'empty').touch()
        self.assertEqual(self.categories(['source', 'empty']), set())

    def test_tracked_parent_link_does_not_scan_unrelated_tree(self):
        external = self.root / 'outside'
        external.mkdir()
        (external / 'source').write_bytes(b'clean synthetic fixture\n')
        (self.tree / 'parent').symlink_to(external, target_is_directory=True)
        self.assertIn('tracked-file-unreadable', self.categories(['parent/source']))

    def test_plain_file_limit_refuses_without_reading_a_prefix_as_complete(self):
        with mock.patch.object(GATE, 'MAX_TRACKED_BYTES', 4, create=True):
            self.assertIn('tracked-file-unreadable', self.categories(['source']))

    def test_aggregate_read_budget_refuses(self):
        (self.tree / 'other').write_bytes(b'clean synthetic fixture\n')
        with mock.patch.object(GATE, 'MAX_TRACKED_TOTAL_BYTES', self.file.stat().st_size, create=True):
            self.assertIn('tracked-file-unreadable', self.categories(['source', 'other']))

    def test_leaf_link_target_text_still_scanned_never_dereferenced(self):
        marker = '192.0.2.73'
        (self.tree / 'link').symlink_to(marker)
        result = GATE.scan(self.tree, ['link'], [marker])
        self.assertIn('private-fleet-value', {r['class'] for r in result})

    def test_traversal_and_non_regular_inputs_refuse(self):
        (self.root / 'outside').write_text('clean fixture')
        os.mkfifo(self.tree / 'fifo')
        for name in ('../outside', 'fifo', '.', '/outside'):
            self.assertIn('tracked-file-unreadable', self.categories([name]))

    def test_changed_open_file_refuses(self):
        real_read = os.read
        changed = False
        def mutate(fd, count):
            nonlocal changed
            raw = real_read(fd, count)
            if raw and not changed:
                changed = True
                self.file.write_bytes(b'changed during read')
            return raw
        with mock.patch.object(GATE.os, 'read', side_effect=mutate):
            self.assertIn('tracked-file-unreadable', self.categories(['source']))


    def test_ancestor_replaced_during_read_refuses(self):
        # Final ancestor recheck: mid-read, the held parent is renamed away and
        # a link or a directory with the same clean content takes its name.
        for replacement in ('link', 'directory'):
            with self.subTest(replacement=replacement):
                parent = self.tree / ('parent-' + replacement)
                other = self.root / ('other-' + replacement)
                for directory in (parent, other):
                    directory.mkdir()
                    (directory / 'source').write_bytes(b'clean synthetic fixture\n')
                name = parent.name + '/source'
                self.assertEqual(self.categories([name]), set())
                real_read, swapped = os.read, []
                def swap(fd, count):
                    raw = real_read(fd, count)
                    if not swapped:
                        swapped.append(True)
                        parent.rename(self.root / ('moved-' + replacement))
                        if replacement == 'link':
                            parent.symlink_to(other, target_is_directory=True)
                        else:
                            other.rename(parent)
                    return raw
                with mock.patch.object(GATE.os, 'read', side_effect=swap):
                    self.assertIn('tracked-file-unreadable', self.categories([name]))
                self.assertEqual(swapped, [True])

if __name__ == '__main__':
    unittest.main()
