"""The monitor's installed guard path calls the saved native writer wait."""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/lib'))
import aegis_initrd_policy as policy
import test_monitor_state_probes as probes

monitor = probes.monitor


class NativeWriterBridge(unittest.TestCase):
    def test_only_exact_native_answers_are_accepted_and_original_fd_is_passed(self):
        @contextlib.contextmanager
        def image():
            yield 100, '0' * 64

        for answer in (b'acquired\n', b'not-native\n', b'', b'acquired\nextra'):
            with self.subTest(answer=answer), mock.patch.object(policy.MANIFEST.__class__,
                    'exists', return_value=True), mock.patch.object(policy, 'trusted_read',
                    return_value=b'{"removal_runtime": {}}'), mock.patch.object(
                    policy, 'saved_removal_image', image), mock.patch.object(
                    policy, 'removal_call', return_value=answer) as call:
                if answer in (b'acquired\n', b'not-native\n'):
                    self.assertEqual(policy.wait_removal_writer(7), answer == b'acquired\n')
                else:
                    with self.assertRaises(ValueError):
                        policy.wait_removal_writer(7)
                call.assert_called_once_with(100, ('wait-native-writer', '--guard-fd', '7'),
                                             (7,), timeout=110)

    def test_absent_or_old_owner_uses_existing_writer_admission(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(
                policy, 'MANIFEST', Path(directory) / 'manifest'), mock.patch.object(
                policy, 'saved_removal_image') as image:
            self.assertFalse(policy.wait_removal_writer(7))
            policy.MANIFEST.write_text('{}')
            with mock.patch.object(policy, 'trusted_read', return_value=b'{}'):
                self.assertFalse(policy.wait_removal_writer(7))
            image.assert_not_called()

    def test_busy_guard_propagates_native_failure_without_legacy_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            path, _, _, original = probes.StateProbes.held_lock(self, directory)
            trusted = SimpleNamespace(st_dev=original.st_dev, st_ino=original.st_ino,
                st_mode=original.st_mode, st_uid=0, st_nlink=1)
            with mock.patch.object(monitor, 'LOCK', path), mock.patch.object(
                    monitor.os, 'fstat', return_value=trusted), mock.patch.object(
                    Path, 'lstat', return_value=trusted), mock.patch.object(
                    monitor, '_ordinary_without_auto_lease', return_value=True), mock.patch.object(
                    monitor, '_wait_native_removal_writer', side_effect=ValueError('native refused')), \
                    mock.patch.object(monitor, '_wait_ordinary_v1_writer') as legacy:
                with self.assertRaisesRegex(ValueError, 'native refused'), monitor.guard_lock():
                    self.fail('failure admitted')
                legacy.assert_not_called()

    def test_native_branch_runs_before_legacy_and_does_not_publish_assessment(self):
        for native in (False, True):
            with self.subTest(native=native), tempfile.TemporaryDirectory() as directory:
                path, held, _, original = probes.StateProbes.held_lock(self, directory)
                trusted = SimpleNamespace(st_dev=original.st_dev, st_ino=original.st_ino,
                    st_mode=original.st_mode, st_uid=0, st_nlink=1)
                calls = []

                def release(fd):
                    calls.append('native')
                    if native:
                        fcntl.flock(held, fcntl.LOCK_UN)
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return native

                def legacy(fd, _):
                    calls.append('legacy')
                    fcntl.flock(held, fcntl.LOCK_UN)
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

                with mock.patch.object(monitor, 'LOCK', path), mock.patch.object(
                        monitor.os, 'fstat', return_value=trusted), mock.patch.object(
                        Path, 'lstat', return_value=trusted), mock.patch.object(
                        monitor, '_ordinary_without_auto_lease', return_value=True), mock.patch.object(
                        monitor, '_wait_native_removal_writer', side_effect=release), mock.patch.object(
                        monitor, '_wait_ordinary_v1_writer', side_effect=legacy), mock.patch.object(
                        monitor, 'assess_foreign_policy') as assess:
                    with monitor.guard_lock() as fd:
                        contender = os.open(path, os.O_RDONLY)
                        try:
                            with self.assertRaises(BlockingIOError):
                                fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        finally:
                            os.close(contender)
                    assess.assert_not_called()
                self.assertEqual(calls, ['native'] if native else ['native', 'legacy'])

    @unittest.skipUnless(sys.platform == 'linux', 'Linux sealed source descriptor')
    def test_source_proof_is_sealed_and_lives_until_context_exit(self):
        with policy.removal_writer_source():
            names = [int(name) for name in os.listdir('/proc/self/fd')
                if os.path.exists('/proc/self/fd/' + name) and
                os.readlink('/proc/self/fd/' + name) ==
                '/memfd:aegis-removal-writer-v1 (deleted)']
            self.assertEqual(len(names), 1)
            fd = names[0]
            self.assertEqual(fcntl.fcntl(fd, fcntl.F_GET_SEALS), fcntl.F_SEAL_WRITE |
                fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
            proof = json.loads(os.pread(fd, 4096, 0))
            self.assertEqual(proof['pid'], os.getpid())
            self.assertEqual(os.fstat(proof['source_fd']).st_ino, os.stat(policy.__file__).st_ino)
            with self.assertRaises(OSError):
                os.pwrite(fd, b'x', 0)
        for closed in (fd, proof['source_fd']):
            with self.assertRaises(OSError):
                os.fstat(closed)


@unittest.skipUnless(os.environ.get('AEGIS_WRITER_FIXTURE'), 'cargo supplies the live writer')
class NativeWriterKernel(unittest.TestCase):
    def test_installed_monitor_receives_the_original_guard_ofd_from_native_wait(self):
        root = Path(os.environ['AEGIS_WRITER_FIXTURE'])
        lock = root / os.environ['AEGIS_WRITER_LOCK'][1:]
        actual_lstat = Path.lstat
        actual_fstat = os.fstat

        def trusted(info):
            return SimpleNamespace(st_dev=info.st_dev, st_ino=info.st_ino,
                st_mode=info.st_mode, st_uid=0, st_nlink=info.st_nlink)

        @contextlib.contextmanager
        def image():
            yield 100, '0' * 64

        def call(_, arguments, inherited=(), timeout=90):
            self.assertEqual(arguments[0], 'wait-native-writer')
            self.assertEqual(inherited, (int(arguments[2]),))
            seen, send = os.pipe()
            try:
                environment = dict(os.environ, AEGIS_HELPER_FIXTURE=str(root),
                    AEGIS_HELPER_ARGUMENTS=json.dumps(arguments), AEGIS_WRITER_SEEN_FD=str(send))
                child = subprocess.Popen([os.environ['AEGIS_HELPER_WORKER'], '--exact',
                    'runtime::tests::helper_tests::worker', '--nocapture'], env=environment,
                    pass_fds=(*inherited, send), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                os.close(send)
                send = None
                self.assertEqual(os.read(seen, 1), b'1')
                print('writer-seen', flush=True)
                output, error = child.communicate(timeout=20)
                self.assertEqual(child.returncode, 0, error)
                self.assertTrue(output.endswith(b'acquired\n'), output)
                return b'acquired\n'
            finally:
                os.close(seen)
                if send is not None:
                    os.close(send)
                if 'child' in locals() and child.poll() is None:
                    child.kill()
                    child.wait()

        with contextlib.ExitStack() as stack:
            for target, name, value in (
                (policy, 'MANIFEST', root / 'var/lib/aegis-install/boot-backup/manifest.json'),
                (policy, 'trusted_read', lambda path: path.read_bytes()),
                (policy, 'saved_removal_image', image), (policy, 'removal_call', call),
                (monitor, 'LOCK', lock),
                (monitor.os, 'fstat', lambda fd: trusted(actual_fstat(fd))),
                (Path, 'lstat', lambda path: trusted(actual_lstat(path))),
                (monitor, '_ordinary_without_auto_lease', lambda: True),
            ):
                stack.enter_context(mock.patch.object(target, name, value))
            legacy = stack.enter_context(mock.patch.object(monitor, '_wait_ordinary_v1_writer',
                side_effect=AssertionError('legacy admission must not run')))
            assess = stack.enter_context(mock.patch.object(monitor, 'assess_foreign_policy'))
            with monitor.guard_lock() as held:
                contender = os.open(lock, os.O_RDONLY)
                try:
                    self.assertEqual(actual_fstat(held).st_ino, actual_fstat(contender).st_ino)
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    os.close(contender)
            legacy.assert_not_called()
            assess.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=2)
