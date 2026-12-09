#!/usr/bin/env python3
"""Raw Android metadata/tree input contracts; no Cargo, Gradle or downloads."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('android_notice_graph_test', ROOT / 'scripts/android_notice_graph.py')
GRAPH = importlib.util.module_from_spec(spec); spec.loader.exec_module(GRAPH)


class AndroidNoticeGraph(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name).resolve()
        self.metadata, self.tree = root / 'metadata.json', root / 'tree.txt'
        self.package = {'id': 'registry-fixture', 'name': 'fixture', 'version': '1.0.0',
                        'source': GRAPH.REGISTRY, 'manifest_path': '<host>/cache/fixture-1.0.0/Cargo.toml',
                        'license': 'MIT', 'license_file': '<host>/cache/fixture-1.0.0/LICENSE', 'repository': None}
        self.payload = {'packages': [self.package], 'workspace_members': []}
        self.expected = {'packages': [{'name': 'fixture', 'version': '1.0.0',
                         'source': GRAPH.REGISTRY, 'license': 'MIT', 'license_file': 'LICENSE', 'repository': None}]}
        self.write()

    def write(self, tree='fixture v1.0.0 MIT\nfixture v1.0.0 MIT (*)\n'):
        self.metadata.write_text(json.dumps(self.payload)); self.tree.write_text(tree)
        self.rehash()

    def rehash(self):
        self.expected['metadata_sha256'] = hashlib.sha256(self.metadata.read_bytes()).hexdigest()
        self.expected['tree_sha256'] = hashlib.sha256(self.tree.read_bytes()).hexdigest()

    def load(self): return GRAPH.receipt_packages(self.metadata, self.tree, self.expected)

    def test_raw_graph_selects_exact_tree_and_normalizes_only_host_license_prefix(self):
        self.assertEqual(self.load(), self.expected['packages'])

    def test_metadata_or_tree_digest_change_refuses(self):
        for path in (self.metadata, self.tree):
            raw = path.read_bytes(); path.write_bytes(raw + b' ')
            with self.assertRaisesRegex(RuntimeError, 'digest mismatch'): self.load()
            path.write_bytes(raw)

    def test_missing_tree_node_and_different_reviewed_roster_refuse(self):
        self.write('unknown v1.0.0 MIT\n')
        with self.assertRaisesRegex(RuntimeError, 'missing from metadata'): self.load()
        self.write(); self.expected['packages'] = []
        with self.assertRaisesRegex(RuntimeError, 'differs from reviewed graph'): self.load()

    def test_duplicate_json_key_and_ambiguous_package_refuse(self):
        self.metadata.write_text(self.metadata.read_text().replace('{', '{"packages":[],', 1)); self.rehash()
        with self.assertRaisesRegex(RuntimeError, 'duplicate'): self.load()
        self.payload['packages'].append(dict(self.package)); self.write()
        with self.assertRaisesRegex(RuntimeError, 'ambiguous'): self.load()

    def test_empty_tree_and_external_license_path_refuse(self):
        self.write('')
        with self.assertRaisesRegex(RuntimeError, 'type/size'): self.load()
        self.package['license_file'] = '/outside/LICENSE'; self.write()
        with self.assertRaisesRegex(RuntimeError, 'external'): self.load()

    def test_receipt_alias_fifo_and_oversized_inputs_refuse(self):
        alias = self.metadata.with_name('alias.json'); alias.symlink_to(self.metadata)
        with self.assertRaises(OSError): GRAPH.receipt_bytes(alias, 1024)
        fifo = self.metadata.with_name('pipe'); os.mkfifo(fifo)
        with self.assertRaisesRegex(RuntimeError, 'type/size'): GRAPH.receipt_bytes(fifo, 1024)
        with self.assertRaisesRegex(RuntimeError, 'type/size'): GRAPH.receipt_bytes(self.metadata, 1)

    def test_cli_missing_scope_or_partner_path_refuses_before_cargo(self):
        wrapper = '''import subprocess,runpy,sys
def forbidden(*a,**k):raise AssertionError('Cargo subprocess forbidden')
subprocess.Popen=forbidden
sys.argv=['scripts/generate-third-party-notices.py',*sys.argv[1:]]
runpy.run_path('scripts/generate-third-party-notices.py',run_name='__main__')
'''
        for args in (['--android-metadata', str(self.metadata), '--android-tree', str(self.tree)],
                     ['--android', '--android-metadata', str(self.metadata)]):
            result = subprocess.run([sys.executable, '-I', '-B', '-c', wrapper, *args], cwd=ROOT,
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn('Cargo subprocess forbidden', result.stderr)


if __name__ == '__main__': unittest.main()
