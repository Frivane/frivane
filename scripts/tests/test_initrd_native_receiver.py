"""Installed receiver contracts; cargo supplies the real native fixture worker."""
import array
import contextlib
import fcntl
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/lib'))
import aegis_initrd_policy as policy
import aegis_initrd_classic as classic


class RetainedDebianProgram(unittest.TestCase):
    """An upgrade leaves another program in /usr/local/bin; an interrupted inverse needs its own."""

    def chosen(self, phase, *, installed=False, saved=True):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, present in (('policy', installed), ('backup', saved), ('bundle/scripts/lib', False)):
                (root / name).mkdir(parents=True)
                if present:
                    (root / name / 'aegis-debian13').write_bytes(b'program')
            (root / 'bundle/bin').mkdir()
            (root / 'bundle/bin/aegis-debian13').write_bytes(b'newer')
            seen = []

            def run(argv, **_):
                seen.append(Path(argv[0]).relative_to(root).as_posix())
                return SimpleNamespace(returncode=0, stdout=b'{"boot_profile":"x"}', stderr=b'')
            with mock.patch.object(policy, 'POLICY_LIB', root / 'policy'), \
                    mock.patch.object(policy, 'BACKUP', root / 'backup'), \
                    mock.patch.object(policy, 'bundle_directory', return_value=str(root / 'bundle/scripts/lib')), \
                    mock.patch.object(policy, 'trusted_read',
                                      return_value=json.dumps({'phase': phase}).encode()), \
                    mock.patch.object(policy.subprocess, 'run', side_effect=run):
                policy._debian13('uninstall')
            self.assertEqual(len(set(seen)), 1)
            return seen[0]

    @unittest.skipIf(os.path.exists('/usr/local/bin/aegis-debian13'), 'installed host')
    def test_only_an_unfinished_inverse_uses_the_copy_beside_the_backups(self):
        for phase in ('uninstalling', 'rolling_back'):
            self.assertEqual(self.chosen(phase), 'backup/aegis-debian13')
            self.assertEqual(self.chosen(phase, installed=True), 'policy/aegis-debian13')
            self.assertEqual(self.chosen(phase, saved=False), 'bundle/bin/aegis-debian13')
        for phase in ('building', 'awaiting_reboot', 'active', 'removed', 'rolled_back'):
            self.assertEqual(self.chosen(phase), 'bundle/bin/aegis-debian13')


@unittest.skipUnless(sys.platform == 'linux', 'Linux descriptor receiver')
class PacketRefusals(unittest.TestCase):
    def test_inherited_fd_cannot_silently_fall_back_to_an_old_inverse(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(policy, 'MANIFEST',
                Path(directory) / 'absent'), mock.patch.object(policy.os, 'geteuid', return_value=0), \
                mock.patch.object(policy, 'GUARD_RECORD', Path(directory)), \
                mock.patch.object(policy, 'ensure_transaction_directory') as prepare, \
                mock.patch.object(sys, 'argv', ['helper', 'uninstall', '--inherited-install-fd=3']):
            with self.assertRaisesRegex(ValueError, 'requires pinned removal runtime'):
                policy.main()
            prepare.assert_not_called()

    def test_missing_pin_and_wrong_protocol_refuse_before_exec(self):
        for owner in ({}, {'removal_runtime': {'protocol': 'old'}}):
            with self.subTest(owner=owner), mock.patch.object(policy, 'trusted_read',
                    return_value=json.dumps(owner).encode()), mock.patch.object(
                    policy.subprocess, 'Popen') as spawn:
                with self.assertRaises(ValueError), policy.saved_removal_image():
                    self.fail('invalid image admitted')
                spawn.assert_not_called()

    def test_bad_packets_close_received_descriptors(self):
        cases = [(b'wrong', 4), (b'aegis-boot-policy-removal-v1\n' + b'0' * 64, 3),
                 (b'aegis-boot-policy-removal-v1\n' + b'0' * 64, 5),
                 (b'x' * 200, 4)]
        with tempfile.TemporaryFile() as source:
            for packet, count in cases:
                class Child:
                    def __init__(self, arguments, **kwargs):
                        descriptor = int(arguments[-1])
                        channel = socket.socket(fileno=os.dup(descriptor))
                        with channel:
                            channel.sendmsg([packet], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                array.array('i', [source.fileno()] * count))])

                    def poll(self):
                        return 0

                    def wait(self, timeout=None):
                        return 0

                @contextlib.contextmanager
                def image():
                    yield source.fileno(), '0' * 64

                before = len(os.listdir('/proc/self/fd'))
                with self.subTest(count=count, packet=packet), mock.patch.object(
                        policy, 'saved_removal_image', image), mock.patch.object(
                        policy.subprocess, 'Popen', Child):
                    with self.assertRaises(ValueError), policy.removal_admission():
                        self.fail('bad packet admitted')
                self.assertIsNone(policy.REMOVAL_HELD)
                self.assertEqual(len(os.listdir('/proc/self/fd')), before)

    def test_old_or_invalid_final_reply_refuses_before_inverse(self):
        native_spawn = subprocess.Popen
        source = self.enterContext(tempfile.TemporaryFile())
        observed = self.enterContext(tempfile.TemporaryFile())
        script = textwrap.dedent('''            import array, os, socket, sys
            sender = socket.socket(fileno=int(sys.argv[1]))
            fd = int(sys.argv[2])
            token = b'0' * 64
            sender.sendmsg([b'aegis-boot-policy-removal-v1\\n' + token],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [fd] * 4))])
            assert sender.recv(128) == b'aegis-boot-policy-received-v1\\n' + token
            os.write(int(sys.argv[4]), b'ack')
            mode = sys.argv[3]
            if mode == 'old':
                pass
            elif mode == 'wrong-token':
                sender.send(b'aegis-boot-policy-held-v1\\n' + b'1' * 64)
            elif mode == 'oversize':
                sender.send(b'aegis-boot-policy-held-v1\\n' + token + b'x' * 512)
            else:
                sender.sendmsg([b'aegis-boot-policy-held-v1\\n' + token],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [fd]))])
        ''')

        @contextlib.contextmanager
        def image():
            yield source.fileno(), '0' * 64

        for mode in ('old', 'wrong-token', 'oversize', 'extra-fd'):
            observed.seek(0)
            observed.truncate()
            def spawn(arguments, **kwargs):
                sender = int(arguments[arguments.index('--channel-fd') + 1])
                return native_spawn([sys.executable, '-I', '-B', '-c', script,
                    str(sender), str(source.fileno()), mode, str(observed.fileno())],
                    pass_fds=(sender, source.fileno(), observed.fileno()),
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            before = len(os.listdir('/proc/self/fd'))
            with self.subTest(mode=mode), mock.patch.object(policy, 'saved_removal_image', image), \
                    mock.patch.object(policy.subprocess, 'Popen', side_effect=spawn), \
                    mock.patch.object(policy, 'inverse_recheck') as inverse:
                with self.assertRaises((OSError, ValueError)), policy.removal_admission():
                    self.fail('unconfirmed handoff admitted')
                inverse.assert_not_called()
            self.assertEqual(os.pread(observed.fileno(), 3, 0), b'ack')
            self.assertIsNone(policy.REMOVAL_HELD)
            self.assertEqual(len(os.listdir('/proc/self/fd')), before)

    def image_fixture(self, raw):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        backup = Path(directory) / 'backup'
        vault = backup / 'removal-runtime'
        vault.mkdir(parents=True, mode=0o700)
        expected = policy.hashlib.sha256(raw).hexdigest()
        executable = vault / (expected + '.elf')
        executable.write_bytes(raw)
        executable.chmod(0o500)
        manifest = backup / 'manifest.json'
        manifest.write_text(json.dumps({'removal_runtime': {
            'protocol': 'aegis-boot-policy-runtime-v1', 'binary_sha256': expected}}))
        self.enterContext(mock.patch.object(policy, 'BACKUP', backup))
        self.enterContext(mock.patch.object(policy, 'MANIFEST', manifest))
        self.enterContext(mock.patch.object(policy, 'trusted_read',
            side_effect=lambda path: Path(path).read_bytes()))
        original = Path.lstat

        def metadata(path):
            value = original(path)
            # Only root identity/ancestor permissions are modelled. Leaf
            # type, links, mode, bytes, memfd and exec are real kernel objects.
            fields = {name: getattr(value, name) for name in dir(value) if name.startswith('st_')}
            fields.update(st_uid=0, st_gid=0)
            if path != executable:
                fields['st_mode'] &= ~0o022
            return SimpleNamespace(**fields)

        self.enterContext(mock.patch.object(Path, 'lstat', metadata))
        return executable

    def test_sealed_saved_image_survives_named_source_change(self):
        executable = self.image_fixture(
            b'#!/bin/sh\nprintf "aegis-boot-policy-runtime-v1\\n"\n')
        with policy.saved_removal_image() as (image, expected):
            executable.chmod(0o700)
            executable.write_bytes(b'corrupted source')
            self.assertEqual(policy.removal_call(image, ('runtime-version',)),
                             b'aegis-boot-policy-runtime-v1\n')
            with self.assertRaises(OSError):
                os.ftruncate(image, 0)

    def test_saved_runtime_wrong_version_refuses(self):
        self.image_fixture(b'#!/bin/sh\nprintf "old-protocol\\n"\n')
        with self.assertRaises(ValueError), policy.saved_removal_image():
            self.fail('old saved runtime admitted')

    def test_saved_runtime_missing_corrupt_linked_or_writable_refuses(self):
        for mutation in ('missing', 'corrupt', 'symlink', 'writable'):
            with self.subTest(mutation=mutation), contextlib.ExitStack() as cleanup:
                # Each subcase has its own patches and cleanup stack.
                case = PacketRefusals()
                cleanup.callback(case.doCleanups)
                executable = case.image_fixture(b'#!/bin/sh\nexit 0\n')
                if mutation == 'missing':
                    executable.unlink()
                elif mutation == 'corrupt':
                    executable.chmod(0o700)
                    executable.write_bytes(b'different bytes')
                    executable.chmod(0o500)
                elif mutation == 'symlink':
                    executable.unlink()
                    executable.symlink_to('/bin/true')
                else:
                    executable.chmod(0o700)
                with self.assertRaises((OSError, ValueError)), policy.saved_removal_image():
                    self.fail('unsafe runtime admitted')


@unittest.skipUnless(os.environ.get('AEGIS_HELPER_WORKER'), 'run by narrow Rust crate test')
class NativeReceiver(unittest.TestCase):
    def setUp(self):
        self.root = Path(os.environ['AEGIS_HELPER_FIXTURE'])
        self.worker = os.environ['AEGIS_HELPER_WORKER']
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.image = os.open(self.worker, os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, self.image)
        original_popen = subprocess.Popen

        def spawn(arguments, **kwargs):
            if arguments[1:3] == ['profile', 'boot-policy-removal']:
                kwargs['env'] = {**kwargs['env'],
                    'AEGIS_HELPER_FIXTURE': str(self.root),
                    'AEGIS_HELPER_ARGUMENTS': json.dumps(arguments[3:])}
                arguments = [self.worker, '--exact', 'runtime::tests::helper_tests::worker',
                             '--nocapture']
            return original_popen(arguments, **kwargs)

        @contextlib.contextmanager
        def image():
            manifest = self.path('/var/lib/aegis-install/boot-backup/manifest.json')
            yield self.image, json.loads(manifest.read_bytes())['removal_runtime']['binary_sha256']

        self.stack.enter_context(mock.patch.object(policy, 'saved_removal_image', image))
        self.stack.enter_context(mock.patch.object(policy.subprocess, 'Popen', spawn))
        self.stack.enter_context(mock.patch.object(policy, 'MANIFEST',
            self.path('/var/lib/aegis-install/boot-backup/manifest.json')))
        self.stack.enter_context(mock.patch.object(policy, 'GUARD_RECORD',
            self.path('/var/lib/aegis-install/client/device-guard.conf')))
        self.stack.enter_context(mock.patch.object(policy, 'trusted_read',
            side_effect=lambda path: Path(path).read_bytes()))
        self.guard = self.path('/var/lib/aegis-install/client/device-guard.conf')
        self.guard_raw = self.guard.read_bytes()
        self.addCleanup(self.guard.write_bytes, self.guard_raw)

    def path(self, logical):
        return self.root / logical.lstrip('/')

    def assert_contended(self, descriptors):
        for descriptor in descriptors[:3]:
            other = os.open('/proc/self/fd/' + str(descriptor), os.O_RDONLY)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(other)

    def test_all_three_native_ofds_stay_held_until_exit(self):
        with policy.removal_admission():
            _, descriptors, token = policy.REMOVAL_HELD
            self.assertEqual(len(token), 64)
            self.assert_contended(descriptors)
            policy.inverse_recheck()
            self.assert_contended(descriptors)
        self.assertIsNone(policy.REMOVAL_HELD)
        for descriptor in descriptors:
            with self.assertRaises(OSError):
                os.fstat(descriptor)

    def test_source_proof_survives_through_the_last_native_recheck(self):
        observed = []
        native_recheck = policy.inverse_recheck

        def check():
            found = []
            for name in os.listdir('/proc/self/fd'):
                try:
                    if os.readlink('/proc/self/fd/' + name) == '/memfd:aegis-removal-writer-v1 (deleted)':
                        found.append(int(name))
                except FileNotFoundError:
                    pass
            self.assertEqual(len(found), 1)
            proof = json.loads(os.pread(found[0], 4096, 0))
            os.fstat(proof['source_fd'])
            observed.append((found[0], proof['source_fd']))
            native_recheck()

        with mock.patch.object(policy, 'inverse_recheck', side_effect=check):
            with policy.removal_admission():
                self.assertEqual(len(observed), 1)
        self.assertEqual(len(observed), 2)
        self.assertEqual(observed[0], observed[1])
        for descriptor in observed[0]:
            with self.assertRaises(OSError):
                os.fstat(descriptor)

    def test_guard_closes_before_state_after_the_last_native_recheck(self):
        original_close = os.close
        sequence = []
        descriptors = ()

        def close(descriptor):
            if descriptor in descriptors:
                sequence.append(descriptor)
            original_close(descriptor)
            if descriptors and descriptor == descriptors[1]:
                os.fstat(descriptors[3])
                probe = os.open(self.path('/var/lib/aegis-install/client/device-guard.conf.lock'),
                                os.O_RDONLY)
                try:
                    fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    original_close(probe)

        with mock.patch.object(policy.os, 'close', side_effect=close):
            with policy.removal_admission():
                descriptors = policy.REMOVAL_HELD[1]
                self.assert_contended(descriptors)
        self.assertEqual(sequence[0], descriptors[1])
        self.assertGreater(sequence.index(descriptors[3]), sequence.index(descriptors[1]))

    def test_changed_guard_refuses_the_next_real_native_check(self):
        with self.assertRaises(ValueError), policy.removal_admission():
            self.guard.write_bytes(self.guard_raw.replace(b'dhcp4=1', b'dhcp4=0'))
            policy.inverse_recheck()

    def test_new_authority_refuses_the_next_real_native_check(self):
        authority = self.path('/var/lib/aegis-install/client/auto-watchdog-pending.json')
        self.addCleanup(authority.unlink, missing_ok=True)
        with self.assertRaises(ValueError), policy.removal_admission():
            authority.write_bytes(b'pending')
            authority.chmod(0o600)
            policy.inverse_recheck()

    def test_main_inverse_uses_received_initrd_lock(self):
        manifest = self.path('/var/lib/aegis-install/boot-backup/manifest.json')
        raw = manifest.read_bytes()
        self.addCleanup(manifest.write_bytes, raw)
        self.enterContext(mock.patch.dict(os.environ, {'AEGIS_BOOT_POLICY_REMOVAL': 'package'}))
        for action in ('uninstall', 'rollback'):
            if action == 'rollback':
                manifest.write_bytes(json.dumps({**json.loads(raw), 'phase': 'uninstalling'}).encode())

            def inverse():
                self.assertIsNotNone(policy.REMOVAL_HELD)
                self.assert_contended(policy.REMOVAL_HELD[1])
                policy.inverse_recheck()
                return {'status': 'fixture-inverse'}

            with self.subTest(action=action), mock.patch.object(policy, 'MANIFEST', manifest), \
                    mock.patch.object(policy, 'trusted_read', side_effect=lambda path: Path(path).read_bytes()), \
                    mock.patch.object(policy.os, 'geteuid', return_value=0), \
                    mock.patch.object(policy, 'ensure_transaction_directory',
                                      side_effect=AssertionError('independent lock acquired')), \
                    mock.patch.object(classic, action, side_effect=inverse), \
                    mock.patch.object(sys, 'argv', ['helper', action]):
                policy.main()

    def test_native_inverse_owner_keeps_the_old_ownership_check(self):
        boot = SimpleNamespace(lstat=lambda: SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_gid=0))
        with policy.removal_admission(), mock.patch.object(classic, 'BOOT', boot), \
                mock.patch.object(policy, 'verify_ownership') as verify, \
                mock.patch.object(policy, '_cloud_preparation_quiet',
                                  side_effect=AssertionError('old quiet gate used')):
            manifest = classic._inverse_owner(('active',))
            verify.assert_called_once_with(manifest, partial=False, allow_previous=True)

    def test_legacy_inverse_keeps_the_strict_quiet_gate(self):
        with mock.patch.object(policy, 'verify_ownership'), mock.patch.object(
                policy, '_cloud_preparation_quiet', side_effect=ValueError('armed legacy guard')):
            with self.assertRaisesRegex(ValueError, 'armed legacy guard'):
                classic._inverse_owner(('active',))

    def test_inherited_read_write_install_ofd_is_kept_by_its_original_holder(self):
        lock = self.path('/run/aegis-auto-install.lock')
        with lock.open('r+b') as original:
            fcntl.flock(original, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with policy.removal_admission(original.fileno()):
                self.assert_contended(policy.REMOVAL_HELD[1])
                policy.inverse_recheck()
            independent = os.open(lock, os.O_RDONLY)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(independent, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(independent)

    def test_unlocked_inherited_fd_refuses_before_inverse(self):
        with self.path('/run/aegis-auto-install.lock').open('r+b') as original:
            with self.assertRaises(ValueError), policy.removal_admission(original.fileno()):
                self.fail('unlocked original admitted')

    def test_generated_prerm_passes_original_fd_to_the_real_receiver(self):
        import test_installer_removal_fail_closed as removal
        hook, _ = removal.generated_hook(self.root, 'prerm')
        # Existing retained-helper provenance is covered by its own hook tests.
        hook['_retained_boot_helper_ok'] = lambda: True
        helper = self.path('/var/lib/aegis-install/boot-backup/purge-helper/aegis_initrd_policy.py')
        helper.parent.mkdir(exist_ok=True)
        helper.write_text(textwrap.dedent('''\
            import sys
            from unittest import mock
            sys.path.insert(0, %r)
            import test_initrd_native_receiver as bridge
            case = bridge.NativeReceiver()
            case.setUp()
            def inverse():
                case.assert_contended(bridge.policy.REMOVAL_HELD[1])
                bridge.policy.inverse_recheck()
                return {'status': 'fixture-inverse'}
            try:
                with mock.patch.object(bridge.policy.os, 'geteuid', return_value=0), \\
                        mock.patch.object(bridge.classic, 'uninstall', side_effect=inverse):
                    bridge.policy.main()
            finally:
                case.doCleanups()
            ''') % str(ROOT / 'scripts/tests'))
        with self.path('/run/aegis-auto-install.lock').open('r+b') as original:
            fcntl.flock(original, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with mock.patch.dict(os.environ, {'AEGIS_BOOT_POLICY_INSTALL_FD': str(original.fileno())}):
                self.assertTrue(hook['uninstall_boot_policy']({'owner': True}))
            self.assertEqual(self.guard.read_bytes(), self.guard_raw)


class InverseWriteChecks(unittest.TestCase):
    def test_no_atomic_write_or_command_after_failed_recheck(self):
        with mock.patch.object(policy, 'inverse_recheck', side_effect=ValueError('revoked')):
            with mock.patch.object(policy.subprocess, 'run') as spawn:
                with self.assertRaisesRegex(ValueError, 'revoked'):
                    policy.command('/usr/bin/true')
                spawn.assert_not_called()
            with tempfile.TemporaryDirectory() as root:
                destination = Path(root) / 'must-not-exist'
                with self.assertRaisesRegex(ValueError, 'revoked'):
                    policy.atomic(destination, b'unsafe', 0o600)
                self.assertFalse(destination.exists())

    def test_classic_copy_and_policy_removal_recheck_before_mutation(self):
        with mock.patch.object(policy, 'inverse_recheck', side_effect=ValueError('revoked')):
            with self.assertRaisesRegex(ValueError, 'revoked'):
                classic._copy_image(Path('/missing-source'), Path('/missing-destination'))
            with tempfile.TemporaryDirectory() as root:
                owned = Path(root) / 'owned'
                owned.write_bytes(b'owned')
                candidate = Path(root) / 'candidate'
                with self.assertRaisesRegex(ValueError, 'revoked'):
                    classic.run_builder(candidate, '6.8.0-fixture')
                self.assertFalse(candidate.exists())
                with mock.patch.object(policy, 'verify_ownership'), mock.patch.object(
                        policy, 'owned_policy_sources', return_value={owned: {b'owned'}}), \
                        mock.patch.object(policy, 'trusted_read', return_value=b'owned'):
                    with self.assertRaisesRegex(ValueError, 'revoked'):
                        classic.remove_policy({})
                self.assertEqual(owned.read_bytes(), b'owned')


if __name__ == '__main__':
    unittest.main()
