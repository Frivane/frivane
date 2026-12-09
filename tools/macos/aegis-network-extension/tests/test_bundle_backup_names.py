"""Backup discovery spans the visible app rename without moving old copies."""
import pathlib
import subprocess
import sys
import tempfile
import unittest


PIPELINE = pathlib.Path(__file__).resolve().parents[1] / 'packaging/pipeline.py'


class BundleBackupNames(unittest.TestCase):
    def latest(self, directory):
        result = subprocess.run(
            [sys.executable, '-I', '-B', str(PIPELINE), 'latest-uninstalled',
             '--dir', str(directory)], capture_output=True, text=True, check=True)
        return result.stdout.strip()

    def test_both_visible_names_can_be_the_only_retained_copy(self):
        for name in ('AEGIS', 'Frivane'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                directory = pathlib.Path(temporary)
                copy = directory / f'{name}.app.uninstalled-67-20261204T120000Z'
                copy.mkdir()
                self.assertEqual(self.latest(directory), str(copy))
                self.assertTrue(copy.is_dir())

    def test_timestamp_and_retry_order_span_both_names(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            names = ('Frivane.app.uninstalled-67-20261203T120000Z.9',
                     'AEGIS.app.uninstalled-66-20261204T120000Z.1',
                     'Frivane.app.uninstalled-67-20261204T120000Z.2')
            for name in names:
                (directory / name).mkdir()
            self.assertEqual(self.latest(directory), str(directory / names[-1]))
            self.assertEqual(sorted(p.name for p in directory.iterdir()), sorted(names))

    def test_unrelated_or_malformed_names_are_ignored(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            for name in ('Other.app.uninstalled-67-20261204T120000Z',
                         'FrivaneXapp.uninstalled-67-20261204T120000Z',
                         'Frivane.app.uninstalled-67-20261204T120000Z.0',
                         'AEGIS.app.uninstalled-67-20261204T120000Z.extra'):
                (directory / name).mkdir()
            self.assertEqual(self.latest(directory), '')


if __name__ == '__main__':
    unittest.main()
