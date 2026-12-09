#!/usr/bin/env python3
"""Android staging reads the compiled roster and requires release authority."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('stage_own', Path(__file__).with_name('stage-own-server-assets.py'))
STAGE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(STAGE)


class ReleaseKeys(unittest.TestCase):
    def test_current_roster_has_one_fingerprinted_key(self):
        keys = STAGE.release_keys(ROOT)
        self.assertEqual(len(keys), 1)
        self.assertEqual(hashlib.sha256(keys[0]).hexdigest(),
                         '1b16de3ea75bb78aa15ab39ea0727194bf99d59cf1c721c45c9c57b41171e0fa')

    def test_classic_mldsa_field_and_legacy_shape_match_but_other_policies_refuse(self):
        source = (ROOT / 'aegis-own-server-policy/src/release_keys.rs').read_text()
        self.assertIn('mldsa65: None,', source)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy = root / 'aegis-own-server-policy/src/release_keys.rs'
            policy.parent.mkdir(parents=True)
            policy.write_text(source)
            keys = STAGE.release_keys(root)
            policy.write_text(source.replace('mldsa65: None,', ''))
            self.assertEqual(STAGE.release_keys(root), keys)
            for field in ('mldsa65: Some(&[1; 1952]),', 'mldsa65: UNKNOWN,',
                          'mldsa65: None, unknown_policy: true,'):
                policy.write_text(source.replace('mldsa65: None,', field))
                with self.assertRaises(ValueError):
                    STAGE.release_keys(root)

    def test_empty_roster_refuses_before_package_access(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / 'out'
            with patch.object(STAGE, 'release_keys', return_value=[]), patch.object(
                    STAGE, 'read_sums', side_effect=AssertionError('package access')):
                with self.assertRaises(SystemExit) as stopped:
                    STAGE.stage('release', out, 'missing')
            self.assertEqual(stopped.exception.code, 3)
            self.assertFalse(out.exists())

    def test_missing_expression_and_mismatched_rosters_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy = root / 'aegis-own-server-policy/src/release_keys.rs'
            policy.parent.mkdir(parents=True)
            source = (ROOT / 'aegis-own-server-policy/src/release_keys.rs').read_text()
            for invalid in ('', "pub const RELEASE_KEYS: &[ReleaseKey<'static>] = &[ReleaseKey { public: [7; 32] }];",
                            source.replace('1b16de3e', '00000000')):
                policy.write_text(invalid)
                with self.assertRaises(ValueError):
                    STAGE.release_keys(root)

    def test_release_requires_release_gate_and_verified_release_reply(self):
        with patch.object(STAGE.subprocess, 'run') as run:
            run.return_value.returncode = 0
            run.return_value.stdout = json.dumps({'verified': True, 'arch': 'aarch64'})
            self.assertFalse(STAGE.verify('provision', 'package', 'public', 'aarch64', release=True)[0])
            self.assertEqual(run.call_args.args[0][1], 'release-gate')
            run.return_value.stdout = json.dumps({'release_package_verified': True, 'arch': 'aarch64'})
            self.assertTrue(STAGE.verify('provision', 'package', 'public', 'aarch64', release=True)[0])

    def test_release_staging_uses_roster_for_both_architectures(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, out = root / 'packages', root / 'out'
            source.mkdir()
            sums = []
            for arch in ('x86_64', 'aarch64'):
                raw = (arch + '-signed-fixture').encode()
                (source / (arch + '.aegis')).write_bytes(raw)
                sums.append(hashlib.sha256(raw).hexdigest() + ' ' + arch + '.aegis')
            (source / 'SHA256SUMS').write_text('\n'.join(sums))
            binary = root / 'provision'; binary.touch()
            seen = []
            def verify(binary, package, public, arch, release=False):
                self.assertTrue(release)
                self.assertEqual(Path(public).read_bytes(), STAGE.release_keys(ROOT)[0])
                seen.append(arch)
                return True, 'release gate accepted'
            with patch.object(STAGE, 'OWNER_DIR', source), patch.object(STAGE, 'verify', side_effect=verify):
                STAGE.stage('release', out, str(binary))
            self.assertEqual(seen, ['x86_64', 'aarch64'])
            self.assertEqual((out / 'verify.pub').read_bytes(), STAGE.release_keys(ROOT)[0])


if __name__ == '__main__':
    unittest.main()
