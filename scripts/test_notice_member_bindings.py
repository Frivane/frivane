#!/usr/bin/env python3
"""Scope coverage regressions without Cargo/rustc or registry mutation."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('notice_scope_members', ROOT / 'scripts/lib/notice_scope_inventory.py')
SCOPES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SCOPES)


class MemberBindings(unittest.TestCase):
    def test_c1_inventory_already_covers_every_current_source_manifest_and_lock(self):
        row = json.loads((ROOT / 'packaging/notices/scope-inventory.json').read_text())
        required = SCOPES.MEMBER_BINDINGS.check(ROOT, row['source_bindings'], SCOPES.source_bytes)
        self.assertTrue(required <= set(row['source_bindings']))
        self.assertIn('Cargo.toml', required)
        self.assertIn('tools/macos/aegis-network-extension/Cargo.lock', required)
        self.assertFalse(SCOPES.MEMBER_BINDINGS.SOURCE_BINDING_EXCEPTIONS)

    def test_glob_member_and_implicit_path_dep_in_generated_tree_are_not_missed(self):
        helper = SCOPES.MEMBER_BINDINGS
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            for path in ('crates/new/Cargo.toml', 'target/referenced/Cargo.toml', 'target/referenced/Cargo.lock'):
                file = root / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text('[package]\nname="synthetic"\nversion="0.1.0"\n' if path.endswith('toml') else 'version=4\n')
            (root / 'Cargo.toml').write_text('[workspace]\nmembers=["crates/*"]\n[workspace.dependencies]\nx={path="target/referenced"}\n')
            with self.assertRaisesRegex(ValueError, 'source bindings incomplete.*crates/new/Cargo.toml'):
                helper.check(root, {'Cargo.toml'}, SCOPES.source_bytes)
            required = helper.required_inputs(root, SCOPES.source_bytes)
            self.assertIn('target/referenced/Cargo.toml', required)
            self.assertIn('target/referenced/Cargo.lock', required)

    def test_exceptions_are_explicit_reasoned_exact_paths_and_not_stale(self):
        helper = SCOPES.MEMBER_BINDINGS
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / 'Cargo.toml').write_text('[workspace]\n')
            for exceptions in ({'Cargo.toml': ''}, {'absent/Cargo.toml': 'reason'}, {'*': 'reason'}):
                with mock.patch.object(helper, 'SOURCE_BINDING_EXCEPTIONS', exceptions), self.assertRaises(ValueError):
                    helper.check(root, set(), SCOPES.source_bytes)
            with mock.patch.object(helper, 'SOURCE_BINDING_EXCEPTIONS', {'Cargo.toml': 'Synthetic control only'}):
                helper.check(root, set(), SCOPES.source_bytes)
                with self.assertRaisesRegex(ValueError, 'stale'):
                    helper.check(root, {'Cargo.toml'}, SCOPES.source_bytes)

    def test_metadata_symlink_and_escaping_member_refuse(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / 'Cargo.toml').write_text('[workspace]\n')
            (root / 'Cargo.lock').symlink_to(root / 'Cargo.toml')
            with self.assertRaisesRegex(ValueError, 'alias'):
                SCOPES.MEMBER_BINDINGS.check(root, {'Cargo.toml'}, SCOPES.source_bytes)
            (root / 'Cargo.lock').unlink()
            (root / 'Cargo.toml').write_text('[workspace]\nmembers=["../escape"]\n')
            with self.assertRaisesRegex(ValueError, 'path rejected'):
                SCOPES.MEMBER_BINDINGS.check(root, {'Cargo.toml'}, SCOPES.source_bytes)

    def test_normalized_external_path_dependency_refuses_before_external_read(self):
        helper = SCOPES.MEMBER_BINDINGS
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp).resolve()
            root = base / 'repository'
            root.mkdir()
            outside = base / 'outside'
            outside.mkdir()
            (outside / 'Cargo.toml').write_text('[package]\nname="outside"\nversion="0.1.0"\n')
            tables = ('dependencies', 'dev-dependencies', 'build-dependencies',
                      'workspace.dependencies', 'target.\'cfg(unix)\'.dependencies',
                      'patch.crates-io')
            for table in tables:
                for path in ('local/../../outside', '../absent', str(outside)):
                    with self.subTest(table=table, path=path):
                        (root / 'Cargo.toml').write_text(f'[{table}]\nx={{path="{path}"}}\n')
                        def read(manifest):
                            self.assertTrue(manifest.is_relative_to(root), 'external metadata must never be read')
                            return SCOPES.source_bytes(manifest)
                        with self.assertRaisesRegex(ValueError, 'path dependency escapes root'):
                            helper.check(root, {'Cargo.toml'}, read)

    def fixture(self, root):
        row = json.loads((ROOT / 'packaging/notices/scope-inventory.json').read_text())
        for relative in row['source_bindings']:
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / relative).read_bytes())
        return row

    def test_new_workspace_member_without_binding_is_not_silently_accepted(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            row = self.fixture(root)
            manifest = root / 'Cargo.toml'
            manifest.write_text(manifest.read_text().replace('members = [', 'members = [\n    "new-policy",', 1))
            row['source_bindings']['Cargo.toml'] = hashlib.sha256(manifest.read_bytes()).hexdigest()
            member = root / 'new-policy/Cargo.toml'
            member.parent.mkdir()
            member.write_text('[package]\nname="new-policy"\nversion="0.1.0"\n')
            inventory = root / 'inventory.json'
            inventory.write_text(json.dumps(row))
            with self.assertRaisesRegex(ValueError, 'source bindings incomplete.*new-policy/Cargo.toml'):
                SCOPES.load(root, inventory)

    def test_new_source_lock_without_binding_is_not_silently_accepted(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            row = self.fixture(root)
            lock = root / 'another-workspace/Cargo.lock'
            lock.parent.mkdir()
            lock.write_text('version = 4\n')
            inventory = root / 'inventory.json'
            inventory.write_text(json.dumps(row))
            with self.assertRaisesRegex(ValueError, 'source bindings incomplete.*another-workspace/Cargo.lock'):
                SCOPES.load(root, inventory)


if __name__ == '__main__':
    unittest.main()
