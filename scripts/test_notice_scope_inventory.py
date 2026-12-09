#!/usr/bin/env python3
"""Pinned scope and future upstream text inputs; never invoke Cargo."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
SCOPES = load('notice_scopes', ROOT / 'scripts/lib/notice_scope_inventory.py')
NOTICES = load('notice_generator', ROOT / 'scripts/generate-third-party-notices.py')
REFRESH = load('notice_refresh', ROOT / 'scripts/refresh-third-party-notice-scopes.py')


class ScopeInputs(unittest.TestCase):
    def test_refresh_retains_audited_scopes_and_adds_live_memberships(self):
        registry = NOTICES.REGISTRY
        old = {'packages': [dict(name='old', version='1.0.0', source=registry,
                                 scopes=['android-arm64-jni-chrome'])],
               'registry_checksums': {'old 1.0.0': 'a' * 64},
               'external_android': {'source_commit': 'reviewed'},
               'audit_inputs': {'graph': 'b' * 64}}
        live = {('new', '2.0.0', registry): {'scopes': {'linux-arm64-desktop'}}}
        lock = ('[[package]]\nname="new"\nversion="2.0.0"\nsource="' + registry +
                '"\nchecksum="' + 'c' * 64 + '"\n').encode()
        result = REFRESH.merge(old, live, {'Cargo.lock': 'd' * 64}, [lock], 'e' * 40)
        self.assertEqual(result['external_android'], old['external_android'])
        self.assertEqual(result['audit_inputs'], old['audit_inputs'])
        self.assertIn(old['packages'][0], result['packages'])
        self.assertEqual(result['source_bindings'], {'Cargo.lock': 'd' * 64})
        self.assertEqual(result['registry_checksums']['new 2.0.0'], 'c' * 64)
        self.assertEqual(result['scope_closures']['linux-arm64-desktop'],
                         [dict(name='new', version='2.0.0', source=registry)])
        old['registry_checksums']['new 2.0.0'] = 'f' * 64
        with self.assertRaisesRegex(ValueError, 'conflicting locked'):
            REFRESH.merge(old, live, {}, [lock], 'e' * 40)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir()))
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.document = json.loads((ROOT / 'packaging/notices/scope-inventory.json').read_text())

    def ledger(self):
        path = self.base / 'scopes.json'
        path.write_text(json.dumps(self.document))
        return path

    def test_default_regeneration_is_offline_and_has_all_new_scopes(self):
        with mock.patch.object(NOTICES, 'cargo', side_effect=AssertionError('Cargo must not run')):
            result = NOTICES.render()
        self.assertEqual(result.encode(), (ROOT / 'THIRD-PARTY-NOTICES').read_bytes())
        for scope in ('windows-x64-client', 'windows-arm64-winctl', 'android-arm64-jni-chrome',
                      'linux-x64-measure', 'linux-arm64-transport-lab', 'linux-x64-geneva-bridge',
                      'linux-x64-debian13', 'linux-arm64-debian13', 'linux-x64-alma98'):
            self.assertIn(scope, result)
        self.assertIn('Rust standard library', result)

    def test_stale_source_binding_refuses_before_cache_use(self):
        self.document['source_bindings']['Cargo.lock'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'inputs changed'):
            SCOPES.load(ROOT, self.ledger())

    def test_foreign_cargo_lock_refuses(self):
        self.document['source_bindings']['Cargo.lock'] = 'f' * 64
        with self.assertRaisesRegex(ValueError, 'inputs changed'):
            SCOPES.load(ROOT, self.ledger())

    def test_missing_debian13_scope_refuses(self):
        for row in self.document['packages']:
            row['scopes'] = [scope for scope in row['scopes'] if not scope.endswith('-debian13')]
        with self.assertRaisesRegex(ValueError, 'profile coverage incomplete'):
            SCOPES.load(ROOT, self.ledger())

    def test_extra_crate_in_debian13_scope_refuses(self):
        for row in self.document['packages']:
            if 'linux-x64-debian13' not in row['scopes']:
                row['scopes'] = sorted([*row['scopes'], 'linux-x64-debian13'])
                break
        else:
            self.fail('every inventoried crate is already in linux-x64-debian13')
        with self.assertRaisesRegex(ValueError, 'closure does not match'):
            SCOPES.load(ROOT, self.ledger())

    def test_dropping_one_debian13_member_refuses(self):
        for row in self.document['packages']:
            if 'linux-x64-debian13' in row['scopes']:
                row['scopes'] = [scope for scope in row['scopes'] if scope != 'linux-x64-debian13']
                break
        else:
            self.fail('linux-x64-debian13 is absent')
        with self.assertRaisesRegex(ValueError, 'closure does not match'):
            SCOPES.load(ROOT, self.ledger())

    def test_missing_alma98_scope_refuses(self):
        for row in self.document['packages']:
            row['scopes'] = [scope for scope in row['scopes'] if scope != 'linux-x64-alma98']
        with self.assertRaisesRegex(ValueError, 'profile coverage incomplete'):
            SCOPES.load(ROOT, self.ledger())

    def test_extra_crate_in_alma98_scope_refuses(self):
        for row in self.document['packages']:
            if 'linux-x64-alma98' not in row['scopes']:
                row['scopes'] = sorted([*row['scopes'], 'linux-x64-alma98'])
                break
        else:
            self.fail('every inventoried crate is already in linux-x64-alma98')
        with self.assertRaisesRegex(ValueError, 'closure does not match'):
            SCOPES.load(ROOT, self.ledger())

    def test_dropping_one_alma98_member_refuses(self):
        for row in self.document['packages']:
            if 'linux-x64-alma98' in row['scopes']:
                row['scopes'] = [scope for scope in row['scopes'] if scope != 'linux-x64-alma98']
                break
        else:
            self.fail('linux-x64-alma98 is absent')
        with self.assertRaisesRegex(ValueError, 'closure does not match'):
            SCOPES.load(ROOT, self.ledger())

    def test_missing_bindings_and_empty_package_graph_refuse(self):
        original = dict(self.document['source_bindings'])
        self.document['source_bindings'] = {}
        with self.assertRaisesRegex(ValueError, 'bindings incomplete'):
            SCOPES.load(ROOT, self.ledger())
        self.document['source_bindings'] = original
        self.document['packages'] = []
        with self.assertRaisesRegex(ValueError, 'inventory empty'):
            SCOPES.load(ROOT, self.ledger())

    def test_archive_manifest_and_license_match_the_same_locked_bytes(self):
        directory = self.base / 'fixture-1.0.0'
        directory.mkdir()
        data = b'synthetic license fixture\n'
        archive = self.base / 'fixture.crate'
        with tarfile.open(archive, 'w:gz') as output:
            item = tarfile.TarInfo('fixture-1.0.0/LICENSE')
            item.size = len(data)
            output.addfile(item, io.BytesIO(data))
        checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
        SCOPES.archive_equal(archive, directory, {'LICENSE': data}, checksum)
        with self.assertRaises(ValueError):
            SCOPES.archive_equal(archive, directory, {'LICENSE': b'wrong bytes'}, checksum)
        with self.assertRaises(ValueError):
            SCOPES.archive_equal(archive, directory, {'LICENSE': data}, '0' * 64)

    def test_future_upstream_text_supplement_binds_exact_vcs_and_bytes(self):
        package = self.base / 'package'
        package.mkdir()
        (package / 'Cargo.toml').write_text('[package]\nlicense = "MIT"\n')
        commit = 'a' * 40
        (package / '.cargo_vcs_info.json').write_text(json.dumps({'git': {'sha1': commit}, 'path_in_vcs': 'crate'}))
        relative = 'packaging/licenses/fixture/LICENSE-MIT'
        path = self.base / relative
        path.parent.mkdir(parents=True)
        text = b'synthetic reviewed upstream license text\n'
        path.write_bytes(text)
        row = {'name': 'fixture', 'version': '1.0.0', 'source': NOTICES.REGISTRY,
               'kind': 'reviewed-upstream-license', 'spdx': 'MIT', 'vcs_sha1': commit,
               'source_url': 'https://example.org/source/license',
               'files': {relative: hashlib.sha256(text).hexdigest()}}
        key = ('fixture', '1.0.0', NOTICES.REGISTRY)
        with mock.patch.object(NOTICES, 'ROOT', self.base):
            _, actual = NOTICES.supplement_texts(key, package, row, {key})
            self.assertEqual(actual[0][1], text)
            path.write_bytes(b'changed')
            with self.assertRaises(RuntimeError):
                NOTICES.supplement_texts(key, package, row, {key})
            path.write_bytes(text)
            row['vcs_sha1'] = 'b' * 40
            with self.assertRaises(RuntimeError):
                NOTICES.supplement_texts(key, package, row, {key})

    def test_canonical_apache_is_not_a_generic_mit_copyright_substitute(self):
        package = self.base / 'package'
        package.mkdir()
        (package / 'Cargo.toml').write_text('[package]\nlicense = "MIT"\n')
        data = b'synthetic standard text\n'
        (self.base / 'LICENSE-APACHE').write_bytes(data)
        key = ('fixture', '1.0.0', NOTICES.REGISTRY)
        row = {'kind': 'canonical-apache-2.0', 'sha256': hashlib.sha256(data).hexdigest()}
        with mock.patch.object(NOTICES, 'ROOT', self.base), self.assertRaises(RuntimeError):
            NOTICES.supplement_texts(key, package, row, {key})


if __name__ == '__main__':
    unittest.main()
