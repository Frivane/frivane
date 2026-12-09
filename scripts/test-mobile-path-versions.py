#!/usr/bin/env python3
"""Source-only cargo-deny wildcard contracts. QA, never user runtime."""
from pathlib import Path
import re
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
MANIFESTS = ('aegis-android-jni/Cargo.toml', 'tools/macos/aegis-network-extension/Cargo.toml')


def path_version_errors(root):
    workspace = tomllib.loads((root / 'Cargo.toml').read_text())
    errors, checked = [], 0
    for relative in MANIFESTS:
        manifest = root / relative
        if not manifest.is_file(): continue
        data = tomllib.loads(manifest.read_text())
        tables = [data, *data.get('target', {}).values()]
        for table in tables:
            for kind in ('dependencies', 'dev-dependencies', 'build-dependencies'):
                for name, entry in table.get(kind, {}).items():
                    if not isinstance(entry, dict): continue
                    if entry.get('workspace'):
                        inherited = workspace['workspace']['dependencies'][name]
                        if isinstance(inherited, str): inherited = {'version': inherited}
                        entry = dict(inherited, **{k: v for k, v in entry.items() if k != 'workspace'})
                    if 'path' not in entry: continue
                    checked += 1
                    target = tomllib.loads((manifest.parent / entry['path'] / 'Cargo.toml').read_text())['package']
                    expected = target['version']
                    if isinstance(expected, dict): expected = workspace['workspace']['package']['version']
                    version = entry.get('version')
                    if not isinstance(version, str) or not re.fullmatch(r'=?[0-9]+\.[0-9]+\.[0-9]+', version) or version.lstrip('=') != expected:
                        errors.append(relative + ':' + name)
    return checked, errors


class MobilePathVersions(unittest.TestCase):
    def test_local_dependencies_have_explicit_matching_nonwildcard_versions(self):
        checked, errors = path_version_errors(ROOT)
        self.assertGreater(checked, 0, 'contract must examine actual path dependencies')
        self.assertEqual(errors, [])

    def test_wildcard_ban_remains_enforced(self):
        self.assertEqual(tomllib.loads((ROOT / 'deny.toml').read_text())['bans']['wildcards'], 'deny')

    def test_explicit_path_versions_are_already_in_their_workspace_lock(self):
        checked = 0
        for relative in MANIFESTS:
            manifest = ROOT / relative
            if not manifest.is_file(): continue
            lock = ROOT / 'Cargo.lock' if relative.startswith('aegis-android-jni/') else manifest.parent / 'Cargo.lock'
            packages = tomllib.loads(lock.read_text())['package']
            for name, entry in tomllib.loads(manifest.read_text()).get('dependencies', {}).items():
                if not isinstance(entry, dict) or 'path' not in entry: continue
                version = entry.get('version'); self.assertIsInstance(version, str, name)
                self.assertTrue(any(p['name'] == entry.get('package', name) and
                                    p['version'] == version.lstrip('=') and 'source' not in p
                                    for p in packages), name)
                checked += 1
        self.assertGreater(checked, 0)


if __name__ == '__main__': unittest.main()
