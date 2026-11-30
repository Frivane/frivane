"""A refused or killed apply must not block the later package removal.

26.04 guest (25 Nov): a refused dracut apply kept /boot/.aegis-candidate-*, the
documented rollback left it there and the package removal refused for good. The
owner manifest now reserves the name before the builder can write it.
"""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/lib'))
import aegis_initrd_classic as classic  # noqa: E402
policy = classic.policy

KERNEL = '7.0.0-38-generic'
TOKEN = '0123456789abcdef'


class RetainedCandidate(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.boot = Path(temporary.name) / 'boot'
        self.boot.mkdir()
        self.manifest = Path(temporary.name) / 'manifest.json'
        for target, name, value in (
                (classic, 'BOOT', self.boot), (classic, 'INVERSE_TOKEN', None),
                (policy, 'MANIFEST', self.manifest),
                (policy, 'trusted_read', lambda path, *_: Path(path).read_bytes()),
                (policy, 'save_manifest', lambda value: self.manifest.write_text(json.dumps(value)))):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def owner(self, **extra):
        value = dict({'phase': 'building', 'backups': {}, 'images': {}}, **extra)
        self.manifest.write_text(json.dumps(value))
        return value

    def names(self):
        return sorted(path.name for path in self.boot.iterdir())

    def test_reserved_names_come_from_the_owner_manifest(self):
        self.owner(inverse_token=TOKEN)
        self.assertEqual(classic.candidate_path('classic-candidate', KERNEL, TOKEN).name,
                         '.aegis-classic-candidate-%s-%s' % (KERNEL, TOKEN))
        # An owner published by an earlier release reserved nothing.
        self.assertRegex(classic.candidate_path('classic-candidate', KERNEL, None).name,
                         '^\\.aegis-classic-candidate-7\\.0\\.0-38-generic-[0-9a-f]{16}$')

    def test_dracut_build_uses_the_reserved_name_and_replaces_its_leftover(self):
        for manifest in (True, False):
            with self.subTest(manifest=manifest):
                self.manifest.unlink(missing_ok=True)
                if manifest:
                    self.owner(inverse_token=TOKEN)
                built = []

                def run(argv, **_):
                    built.append(Path(argv[-1]))
                    self.assertFalse(built[-1].exists())
                    built[-1].write_bytes(b'image')
                    return mock.Mock(returncode=0)

                real = policy.Path
                with mock.patch.object(policy.subprocess, 'run', side_effect=run), \
                     mock.patch.object(policy, 'Path', side_effect=lambda value: real(
                         str(value).replace('/boot/', str(self.boot) + '/', 1))):
                    first = policy.build_candidate(KERNEL, nonce='a' * 64)
                    second = policy.build_candidate(KERNEL, nonce='b' * 64)
                self.assertEqual(first == second, manifest)
                if manifest:
                    self.assertEqual(self.names(), ['.aegis-candidate-%s-%s' % (KERNEL, TOKEN)])
                for path in self.boot.iterdir():
                    path.unlink()

    def test_kernel_preflight_build_uses_the_reserved_name_and_replaces_its_leftover(self):
        for token in (TOKEN, None):
            with self.subTest(token=token):
                built = []

                def run(candidate, *_, **__):
                    self.assertFalse(candidate.exists())
                    candidate.write_bytes(b'image')
                    built.append(candidate)
                    return candidate

                with mock.patch.object(classic, 'verify_build_sources'), \
                     mock.patch.object(policy, 'classic_host_profile'), \
                     mock.patch.object(policy, 'BACKUP', self.boot.parent), \
                     mock.patch.object(classic, 'build_input_snapshot'), \
                     mock.patch.object(classic, 'run_builder', side_effect=run):
                    classic.build_normal(KERNEL, token=token)
                    classic.build_normal(KERNEL, token=token)
                self.assertEqual(built[0] == built[1], token is not None)
                for path in self.boot.iterdir():
                    path.unlink()
        source = (ROOT / 'scripts/lib/aegis_initrd_classic.py').read_text()
        self.assertIn("policy.reserve_candidates(manifest)\n    normal = build_normal(kernel, isolated=True, token=manifest['inverse_token'])", source)

    def test_inverse_drops_the_reserved_candidate_of_both_backends(self):
        foreign = '.aegis-candidate-%s-%s' % (KERNEL, 'f' * 16)
        for kind, kinds in (('candidate', ('restored', 'rollback', 'original', 'candidate')),
                            ('classic-candidate', None)):
            for phase in ('rolling_back', 'uninstalling'):
                with self.subTest(kind=kind, phase=phase):
                    value = self.owner(inverse_token=TOKEN)
                    (self.boot / ('.aegis-%s-%s-%s' % (kind, KERNEL, TOKEN))).write_bytes(b'x')
                    (self.boot / foreign).write_bytes(b'x')
                    classic.begin_inverse(value, phase, [KERNEL], **({'kinds': kinds} if kinds else {}))
                    self.assertEqual(self.names(), [foreign])

    def test_both_inverses_name_the_candidate_of_their_backend(self):
        source = (ROOT / 'scripts/lib/aegis_initrd_policy.py').read_text()
        self.assertEqual(source.count("kinds=('restored', 'rollback', 'original', 'candidate'))"), 2)
        for text in (source, (ROOT / 'scripts/lib/aegis_initrd_classic.py').read_text()):
            # Every apply, fresh or over an owner of an earlier release, reserves before it builds.
            self.assertLess(text.index('reserve_candidates(manifest)\n    for kernel in kernels:'),
                            text.index("phase'] = 'awaiting_reboot'"))

    def test_reservation_is_durable_stable_and_refuses_a_foreign_token(self):
        value = self.owner()
        policy.reserve_candidates(value)
        token = value['inverse_token']
        self.assertRegex(token, '^[0-9a-f]{16}$')
        self.assertEqual(json.loads(self.manifest.read_text())['inverse_token'], token)
        policy.reserve_candidates(value)
        self.assertEqual(value['inverse_token'], token)
        for bad in ('../x', 'f' * 15, '', None, 1):
            with self.subTest(token=bad), self.assertRaises(ValueError):
                policy.reserve_candidates(self.owner(inverse_token=bad))

    def test_owner_without_a_reservation_refuses_the_build(self):
        self.owner()
        with self.assertRaises(KeyError):
            policy.build_candidate(KERNEL, nonce='a' * 64)
        with self.assertRaises(KeyError):
            self._classic_build()

    def _classic_build(self):
        with mock.patch.object(policy, 'classic_host_profile'), \
             mock.patch.object(classic, 'verify_build_sources'), \
             mock.patch.object(policy, 'need'):
            classic.build_candidate(KERNEL, nonce='a' * 64)

    def test_inverse_drops_the_candidate_of_a_kernel_that_is_gone(self):
        value = self.owner(inverse_token=TOKEN, backups={KERNEL: {}})
        (self.boot / ('.aegis-candidate-%s-%s' % (KERNEL, TOKEN))).write_bytes(b'x')
        classic.begin_inverse(value, 'uninstalling', [], kinds=('candidate',))
        self.assertEqual(self.names(), [])


if __name__ == '__main__':
    unittest.main()
