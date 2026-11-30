"""Thin Debian transport: commands and original descriptors, never host policy."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
import aegis_initrd_policy as policy


class DebianDispatchTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.binary = self.root / 'release/bin/aegis-debian13'
        self.calls = []
        self.reply = {'status': 'verified'}
        self.selected = policy.DEBIAN_PROFILE
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(mock.patch.object(policy, 'POLICY_LIB', self.root / 'retained'))
        stack.enter_context(mock.patch.object(policy, 'bundle_directory',
                                              return_value=str(self.root / 'release/scripts/lib')))
        stack.enter_context(mock.patch.object(policy.os.path, 'isfile',
                                              side_effect=lambda p: p == self.binary))
        stack.enter_context(mock.patch.object(policy, 'REMOVAL_HELD', None))
        stack.enter_context(mock.patch.object(policy.subprocess, 'run', side_effect=self.run_native))

    def run_native(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        value = {'boot_profile': self.selected} if argv[2] == 'select' else self.reply
        return SimpleNamespace(returncode=0, stdout=json.dumps(value).encode(), stderr=b'')

    def test_selection_forwards_backend_without_a_lease_or_directory_write(self):
        with mock.patch.object(policy.os, 'open', side_effect=AssertionError('write')):
            self.assertEqual(policy._debian13('select', '--backend', 'classic'),
                             {'boot_profile': policy.DEBIAN_PROFILE})
        argv, call = self.calls[-1]
        self.assertEqual(argv, [str(self.binary), 'policy', 'select', '--backend', 'classic'])
        self.assertEqual(call['pass_fds'], ())
        self.assertEqual(call['env'], {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})

    def test_other_distribution_stays_with_its_existing_backend(self):
        self.selected = None
        self.assertIsNone(policy._debian13('detect'))
        self.assertEqual([argv[2] for argv, _ in self.calls], ['select'])

    def test_apply_passes_the_already_held_transaction_descriptor(self):
        policy._debian13('apply', '--release-root', '/trusted/release', transaction_fd=11)
        argv, call = self.calls[-1]
        self.assertEqual(call['pass_fds'], (11,))
        self.assertEqual(argv[-2:], ['--transaction-fd', '11'])

    def test_inverse_passes_all_four_original_descriptors_and_bound_token(self):
        descriptors = (17, 19, 23, 29)
        token = 'a' * 64
        with mock.patch.object(policy, 'REMOVAL_HELD', (31, descriptors, token)):
            policy._debian13('uninstall', transaction_fd=37)
        argv, call = self.calls[-1]
        self.assertEqual(call['pass_fds'], descriptors)
        self.assertEqual(argv[-4:], ['--held-fds', '17,19,23,29', '--token', token])
        self.assertNotIn('--transaction-fd', argv)

    def test_native_cloud_refusal_is_preserved_without_a_python_positive_path(self):
        message = 'Полный режим Debian 13 требует apt purge cloud-init и обычную перезагрузку.'
        def refused(argv, **kwargs):
            if argv[2] == 'select':
                return self.run_native(argv, **kwargs)
            return SimpleNamespace(returncode=78, stdout=b'', stderr=message.encode())
        with mock.patch.object(policy.subprocess, 'run', side_effect=refused), \
                mock.patch.object(policy, 'ensure_transaction_directory', side_effect=AssertionError('write')):
            with self.assertRaisesRegex(ValueError, 'apt purge cloud-init'):
                policy._debian13('detect')

    def test_imported_verifier_delegates_boot_facts_to_rust(self):
        value = {'boot_identity_verified': True, 'image_profile_verified': True}
        self.reply = value
        with mock.patch.object(policy, 'assessment_seconds', return_value=45):
            result = policy.verify_profile('6.12.117+deb13-cloud-amd64', '/boot/initrd.img-fixture',
                                           boot=True, profile=policy.DEBIAN_PROFILE)
        self.assertEqual(result, value)
        self.assertIn('--boot', self.calls[-1][0])
        self.assertEqual(self.calls[-1][0][-1], 'true')

    def test_readonly_main_uses_no_transaction_directory(self):
        with mock.patch.object(policy, 'MANIFEST', self.root / 'absent'), \
                mock.patch.object(policy.os, 'geteuid', return_value=0), \
                mock.patch.object(policy.signal, 'signal'), mock.patch.object(policy.signal, 'alarm'), \
                mock.patch.object(policy, 'assessment_seconds', return_value=45), \
                mock.patch.object(policy, 'ensure_transaction_directory', side_effect=AssertionError('write')), \
                mock.patch.object(sys, 'argv', ['policy', 'verify', '--boot']), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            policy.main()
        self.assertEqual(json.loads(output.getvalue()), self.reply)

    def test_debian_preparation_never_calls_the_saved_cloud_python_implementation(self):
        def native(action, *arguments, **kwargs):
            if action == 'select':
                return {'boot_profile': policy.DEBIAN_PROFILE}
            raise ValueError('purge cloud-init then reboot')
        with mock.patch.object(policy, '_debian13', side_effect=native), \
                mock.patch.object(policy.os, 'geteuid', return_value=0), \
                mock.patch.object(policy, 'prepare_cloud_dependencies', side_effect=AssertionError('old path')), \
                mock.patch.object(policy, 'ensure_transaction_directory', side_effect=AssertionError('write')), \
                mock.patch.object(sys, 'argv', ['policy', 'prepare-cloud', '--opt-in']):
            with self.assertRaisesRegex(ValueError, 'purge cloud-init'):
                policy.main()


if __name__ == '__main__':
    unittest.main()
