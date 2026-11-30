#!/usr/bin/env python3
"""Offline presence/identity contracts for coordinator-reviewed legal inputs."""
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ReviewedTexts(unittest.TestCase):
    def exact(self, path, digest):
        file = ROOT / path
        self.assertTrue(file.is_file(), path)
        data = file.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
        return data

    def test_geneva_exact_text_is_in_notice_with_unpinned_revision_caveat(self):
        data = self.exact('packaging/licenses/geneva/LICENSE',
                          '652b273f3641e36f89a128829d689f212d96becc8b0b9f2ed57b61a31219f73b')
        self.assertIn(data, (ROOT / 'THIRD-PARTY-NOTICES').read_bytes())
        self.assertIn('AEGIS did not pin a Geneva revision', (ROOT / 'NOTICE').read_text())

    def test_patents_are_exact_and_assembled_next_to_libvpx_license(self):
        data = self.exact('tools/macos/aegis-network-extension/legal/PATENTS-LIBVPX',
                          'cc3273e0694ea5896145e0677699b53471b03ea43021ddc50e7923fbb9f5023c')
        self.assertIn(data, (ROOT / 'THIRD-PARTY-NOTICES').read_bytes())
        source = (ROOT / 'tools/macos/aegis-network-extension/assemble-unsigned.py').read_text()
        self.assertIn("'PATENTS-LIBVPX':", source)

    def test_musl_exact_copyright_is_committed_and_default_pinned(self):
        self.exact('packaging/licenses/musl/COPYRIGHT',
                   'f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af')
        source = (ROOT / 'scripts/build-musl-release.sh').read_text()
        self.assertIn('f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af', source)

    def test_six_objc_crates_use_typed_reviewed_input_and_honest_attribution(self):
        document = json.loads((ROOT / 'scripts/third-party-notice-supplements.json').read_text())
        names = ('objc2', 'objc2-encode', 'objc2-foundation', 'block2',
                 'objc2-core-foundation', 'objc2-system-configuration')
        by_name = {item['name']: item for item in document['packages']}
        for name in names:
            self.assertEqual(by_name[name]['kind'], 'reviewed-upstream-license', name)
        notice = (ROOT / 'THIRD-PARTY-NOTICES').read_text()
        self.assertIn('Authors: Mads Marquart', notice)
        self.assertIn('Historical copyright of the original objc crate', notice)
        self.assertIn('removed 2025-01-22', notice)
        self.assertIn('no current copyright line', notice)

    def test_reviewed_catalog_rejects_changed_bytes_and_unsafe_identity(self):
        spec = importlib.util.spec_from_file_location('notice_generator', ROOT / 'scripts/generate-third-party-notices.py')
        generator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(generator)
        catalog = generator.REVIEWED_LEGAL.CATALOG
        original = json.loads((ROOT / catalog).read_text())
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            for item in original['inputs']:
                destination = root / item['path']
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / item['path'], destination)
            file = root / catalog
            file.write_text(json.dumps(original))
            held = generator._held_license_sources
            self.assertEqual(len(generator.REVIEWED_LEGAL.load(root, held)), 3)
            for field, value in (('kind', 'absent'), ('sha256', '0' * 64),
                                 ('vcs_sha1', 'bad'), ('vcs_sha1', 'a' * 40),
                                 ('path', 'packaging/licenses/../escape'),
                                 ('source_url', 'https://user:password@example.invalid/text')):
                document = json.loads(json.dumps(original))
                document['inputs'][0][field] = value
                file.write_text(json.dumps(document))
                with self.subTest(field=field), self.assertRaises((ValueError, RuntimeError)):
                    generator.REVIEWED_LEGAL.load(root, held)
            file.write_text(json.dumps(original))
            (root / original['inputs'][0]['path']).write_bytes(b'mutated upstream license')
            with self.assertRaises(ValueError):
                generator.REVIEWED_LEGAL.load(root, held)

    def test_objc_typed_input_refuses_wrong_package_commit_license_and_text(self):
        spec = importlib.util.spec_from_file_location('notice_generator', ROOT / 'scripts/generate-third-party-notices.py')
        generator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(generator)
        item = next(row for row in json.loads((ROOT / 'scripts/third-party-notice-supplements.json').read_text())['packages']
                    if row['name'] == 'objc2')
        key = ('objc2', '0.6.3', generator.REGISTRY)
        directory = next((Path.home() / '.cargo/registry/src').glob('*/objc2-0.6.3'))
        column, texts = generator.supplement_texts(key, directory, item, {key})
        self.assertIn('reviewed upstream VCS', column)
        self.assertEqual(len(texts), 4)
        for field, value in (('vcs_sha1', 'a' * 40), ('spdx', 'BSD-3-Clause'),
                             ('files', {'packaging/licenses/objc2/NOTICE': '0' * 64})):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                generator.supplement_texts(key, directory, {**item, field: value}, {key})


if __name__ == '__main__':
    unittest.main()
