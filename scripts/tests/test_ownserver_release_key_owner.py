#!/usr/bin/env python3
"""Owner build-tool controls; only a NON-CRYPTOGRAPHIC keygen test double runs.

No Rust/compiler/Apple tools/network and no real key generation. The private
fixture bytes are the literal NOT-A-KEY marker, never a signing secret.
"""
import contextlib
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / 'tools/macos/owner_release_key.py'
COMMAND = ROOT / 'tools/macos/create-own-server-release-key.command'


class OwnerReleaseKey(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='owner-key-control-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.cli = self.root / 'provision-test-double'
        # Provenance: hand-written protocol stub, not PKCS8 or an Ed25519 key.
        self.cli.write_text('#!' + sys.executable + '\n' + '''
import os,pathlib,sys
assert sys.argv[1]=='keygen'
private=pathlib.Path(sys.argv[sys.argv.index('--private')+1])
public=pathlib.Path(sys.argv[sys.argv.index('--public')+1])
private.write_bytes(b'NOT-A-KEY: keygen protocol test double')
private.chmod(0o600)
public.write_text('01'*32)
public.chmod(0o644)
print('PRIVATE_TEST_STREAM_MUST_NOT_ESCAPE')
print('PRIVATE_TEST_STREAM_MUST_NOT_ESCAPE',file=sys.stderr)
''')
        self.cli.chmod(0o700)
        self.digest = hashlib.sha256(self.cli.read_bytes()).hexdigest()

    def helper(self):
        self.assertTrue(HELPER.is_file(), 'owner key tool is missing')
        spec = importlib.util.spec_from_file_location('owner_release_key_control', HELPER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.owner_home = lambda: self.root  # Isolated home; no real owner directory/key.
        return module

    def test_one_compiled_roster_is_a_reviewable_public_key_fingerprint_pair(self):
        path = ROOT / 'aegis-own-server-policy/src/release_keys.rs'
        self.assertTrue(path.is_file(), 'dedicated reviewed release key roster is missing')
        self.assertIn('pub const RELEASE_KEYS:', path.read_text())
        lib = (ROOT / 'aegis-own-server-policy/src/lib.rs').read_text()
        self.assertIn('pub use release_keys::RELEASE_KEYS;', lib)
        self.assertIn('release_authority::require_key(RELEASE_KEYS, public)', lib)
        self.assertIn('release_authority::gate(RELEASE_KEYS, public, laboratory_keys_enabled())', lib)
        self.assertNotIn('env!', path.read_text())

    def test_command_is_a_local_isolated_owner_tool_not_a_build_or_upload(self):
        self.assertTrue(COMMAND.is_file(), 'Finder command is missing')
        source = COMMAND.read_text()
        self.assertIn('/opt/homebrew/bin/python3 -I -B', source)
        self.assertIn('owner_release_key.py', source)
        self.assertNotIn('sudo', source)
        self.assertNotIn('curl', source)

    def test_public_fingerprint_and_private_modes_use_only_the_protocol_stub(self):
        module = self.helper()
        directory = self.root / 'owner-material'
        result = module.create_key(self.cli, self.digest, directory)
        self.assertEqual(result['public'], '01' * 32)
        self.assertEqual(result['fingerprint'], hashlib.sha256(bytes([1]) * 32).hexdigest())
        self.assertIn('fingerprint:', result['rust_entry'])
        self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((directory / 'own-server.pk8').stat().st_mode), 0o600)

    def test_existing_directory_and_files_are_never_overwritten(self):
        module = self.helper()
        directory = self.root / 'existing'; directory.mkdir(mode=0o700)
        sentinel = directory / 'own-server.pk8'; sentinel.write_bytes(b'NOT-A-KEY sentinel')
        before = sentinel.read_bytes()
        with self.assertRaisesRegex(ValueError, 'already exists'):
            module.create_key(self.cli, self.digest, directory)
        self.assertEqual(sentinel.read_bytes(), before)
        self.assertEqual(list(directory.iterdir()), [sentinel])

    def test_symlink_destination_is_never_followed_or_replaced(self):
        module = self.helper()
        target = self.root / 'untouched'; target.mkdir()
        directory = self.root / 'alias'; directory.symlink_to(target, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'already exists'):
            module.create_key(self.cli, self.digest, directory)
        self.assertTrue(directory.is_symlink())
        self.assertEqual(list(target.iterdir()), [])

    def test_wrong_tool_hash_refuses_before_creating_the_destination(self):
        module = self.helper()
        directory = self.root / 'not-created'
        with self.assertRaisesRegex(ValueError, 'tool digest'):
            module.create_key(self.cli, '0' * 64, directory)
        self.assertFalse(directory.exists())

    def test_owner_output_never_contains_child_streams_or_private_fixture_bytes(self):
        module = self.helper()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = module.main(['--provision-cli', str(self.cli), '--expected-cli-sha256', self.digest,
                                '--directory', str(self.root / 'display')])
        self.assertEqual(code, 0)
        self.assertIn(hashlib.sha256(bytes([1]) * 32).hexdigest(), out.getvalue())
        self.assertNotIn('NOT-A-KEY', out.getvalue() + err.getvalue())
        self.assertNotIn('PRIVATE_TEST_STREAM', out.getvalue() + err.getvalue())

    def test_target_inside_a_checkout_is_refused_without_writes(self):
        module = self.helper()
        checkout = self.root / 'repo'; checkout.mkdir(); (checkout / '.git').mkdir()
        directory = checkout / 'key'
        with self.assertRaisesRegex(ValueError, 'checkout'):
            module.create_key(self.cli, self.digest, directory)
        self.assertFalse(directory.exists())

    def test_symlink_tool_is_not_executed(self):
        module = self.helper()
        alias = self.root / 'tool-alias'; alias.symlink_to(self.cli)
        directory = self.root / 'not-created'
        with self.assertRaisesRegex(ValueError, 'tool must be'):
            module.create_key(alias, self.digest, directory)
        self.assertFalse(directory.exists())

    def test_partial_failure_retains_material_and_refuses_a_second_run(self):
        module = self.helper()
        self.cli.write_text(self.cli.read_text() + '\nsys.exit(7)\n')
        digest = hashlib.sha256(self.cli.read_bytes()).hexdigest()
        directory = self.root / 'partial'
        with self.assertRaisesRegex(ValueError, 'retained'):
            module.create_key(self.cli, digest, directory)
        private = directory / 'own-server.pk8'
        before = private.read_bytes()
        with self.assertRaisesRegex(ValueError, 'already exists'):
            module.create_key(self.cli, digest, directory)
        self.assertEqual(private.read_bytes(), before)

    def test_malformed_public_output_refuses_without_printing_private_material(self):
        module = self.helper()
        self.cli.write_text(self.cli.read_text().replace("public.write_text('01'*32)",
                                                       "public.write_text('not a public key')"))
        digest = hashlib.sha256(self.cli.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError, '64 lowercase hex'):
            module.create_key(self.cli, digest, self.root / 'malformed')

    def test_wrapper_never_opens_the_private_output(self):
        module = self.helper()
        real_open = module.os.open
        def opened(path, *args, **kwargs):
            if isinstance(path, (str, os.PathLike)) and Path(path).name == 'own-server.pk8':
                raise AssertionError('wrapper must not open private output')
            return real_open(path, *args, **kwargs)
        with patch.object(module.os, 'open', side_effect=opened):
            module.create_key(self.cli, self.digest, self.root / 'no-private-read')

    def test_destination_outside_owner_home_is_not_created(self):
        module = self.helper()
        directory = self.root.parent / (self.root.name + '-outside-home')
        with self.assertRaisesRegex(ValueError, 'owner home'):
            module.create_key(self.cli, self.digest, directory)
        self.assertFalse(directory.exists())


if __name__ == '__main__':
    unittest.main()
