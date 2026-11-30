"""A purge erases a classic archive only with that archive's own manifest."""
import json
from pathlib import Path
import tempfile
import unittest
import test_installer_removal_fail_closed as existing

NAME = 'boot-backup-classic-%s-' + 'cd' * 12


class ArchiveOwnership(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.install = self.root / 'var/lib/aegis-install'
        (self.install / 'boot-backup').mkdir(parents=True)
        self.manifest = self.install / 'boot-backup/manifest.json'

    def check(self, owned):
        removed, rolled = NAME % 'removed', NAME % 'rolled_back'
        old = 'boot-backup-removed-' + 'ab' * 12
        for listed, names in (([removed], {removed, old}), ([removed, rolled], {removed, rolled, old}),
                              ([removed + 'x', 'x' + rolled], {old}), ([], {old}), (None, {old})):
            value = {'phase': 'removed', 'histories': listed} if listed is not None else {'phase': 'removed'}
            self.manifest.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')
            for name in (removed, rolled, old, NAME % 'building', removed + 'x', 'boot-backup'):
                with self.subTest(listed=listed, name=name):
                    self.assertEqual(owned(self.install / name), name in names)
        for value in ({'histories': [], 'notes': [removed]}, {'x': {'histories': [removed]}},
                      {'histories': [], 'zz': 'a\n  "histories": [\n    "%s"\n  ]\n' % removed},
                      {'histories': [[removed]]}):
            self.manifest.write_text(json.dumps({'phase': 'removed', **value}, sort_keys=True, indent=2) + '\n')
            with self.subTest(value=value):
                self.assertFalse(owned(self.install / removed))
        self.manifest.unlink()
        self.assertFalse(owned(self.install / removed))

    def test_package_hook(self):
        hook, _ = existing.generated_hook(self.root, 'prerm')
        self.check(lambda path: hook['_owned_boot_archive'](path.name))

    def test_direct_helper_never_selects_a_classic_archive(self):
        text = (Path(__file__).resolve().parents[1] / 'purge-installed-aegis.sh').read_text()
        self.assertEqual(text.count('/boot-backup-removed-*; do'), 2)
        self.assertEqual(text.count('=~ ^boot-backup-removed-[0-9a-f]{24}$ ]] || continue'), 2)
        self.assertNotIn('boot-backup-*', text)
        self.assertNotIn('boot-backup-classic', text)


if __name__ == '__main__':
    unittest.main()
