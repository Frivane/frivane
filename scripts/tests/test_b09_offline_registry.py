"""Cargo.lock, sparse metadata and archive admission regressions."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

S = importlib.util.spec_from_file_location('registry', Path(__file__).resolve().parents[1] / 'qa/b09-linux-store-r1/offline_registry.py')
R = importlib.util.module_from_spec(S);S.loader.exec_module(R)


class RegistryTests(unittest.TestCase):
    def test_complete_locked_supplement_rejects_altered_crate_index_and_manifest(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve();lock = root / 'Cargo.lock';cache = root / 'cache'
            data = b'locked crate';checksum = hashlib.sha256(data).hexdigest()
            lock.write_text('[[package]]\nname="fixture"\nversion="1.0.0"\nsource="registry+https://github.com/rust-lang/crates.io-index"\nchecksum="' + checksum + '"\n')
            crate = cache / f'cache/{R.REGISTRY}/fixture-1.0.0.crate'
            index = cache / f'index/{R.REGISTRY}/.cache/fi/xt/fixture'
            crate.parent.mkdir(parents=True);index.parent.mkdir(parents=True)
            crate.write_bytes(data)
            index.write_bytes(b'\x03\x02\0\0\0etag\0' + json.dumps({'name': 'fixture', 'vers': '1.0.0', 'cksum': checksum}).encode() + b'\0')
            archive = root / 'good.tar';row = R.build(lock, cache, archive)
            manifest = root / 'manifest.json';manifest.write_text(json.dumps(row))
            R.install(lock, archive, manifest, R.sha(manifest), root / 'installed')
            self.assertEqual((root / 'installed' / crate.relative_to(cache)).read_bytes(), data)
            crate.write_bytes(b'wrong')
            with self.assertRaisesRegex(RuntimeError, 'crate_mismatch'):
                R.build(lock, cache, root / 'bad-crate.tar')
            crate.write_bytes(data);index.write_bytes(b'\0{}\0')
            with self.assertRaisesRegex(RuntimeError, 'index_mismatch'):
                R.build(lock, cache, root / 'bad-index.tar')
            manifest.write_text('{}')
            with self.assertRaisesRegex(RuntimeError, 'manifest_changed'):
                R.install(lock, archive, manifest, '0' * 64, root / 'refused')


if __name__ == '__main__':
    unittest.main()
