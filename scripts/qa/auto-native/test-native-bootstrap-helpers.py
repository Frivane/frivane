"""Root Linux controls for finite, read-only classic bootstrap-helper reuse."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location('native_bootstrap_subject',
    ROOT / 'scripts/security/run-installer-auto-native-ci-r10.py')
subject = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(subject)


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0,
                     'real root Linux metadata and ancestry required')
class BootstrapReuse(unittest.TestCase):
    def setUp(self):
        self.original_cwd = Path.cwd()
        os.chdir(ROOT)
        self.temporary = tempfile.TemporaryDirectory(prefix='aegis-bootstrap-', dir='/root')
        self.root = Path(self.temporary.name)
        self.library = self.root / 'helpers/lib'
        self.library.mkdir(parents=True, mode=0o700)
        self.pins = {}
        for name in subject._NATIVE_BOOTSTRAP_NAMES:
            source = 'scripts/lib/' + name
            data = (ROOT / source).read_bytes()
            self.pins[source] = hashlib.sha256(data).hexdigest()
            (self.library / name).write_bytes(data)
            (self.library / name).chmod(0o500)
        self.kernel = 'aegis-bootstrap-test-' + self.root.name
        self.image = Path('/boot/initrd.img-' + self.kernel)
        self.image.write_bytes(b'bounded synthetic image; verifier separately exercised')
        self.image.chmod(0o600)
        self.proof = dict(image_profile_verified=True, boot_identity_verified=True,
            boot_profile='initramfs-tools-0.142ubuntu25.8-arm64-local-v1',
            initramfs_network='absent_verified', network_manager='absent',
            installed_acceptance=False, boot_acceptance=False, kernel=self.kernel,
            initrd_sha256=hashlib.sha256(self.image.read_bytes()).hexdigest(),
            build_nonce='a' * 64)
        self.uname = mock.patch.object(subject.os, 'uname',
            return_value=types.SimpleNamespace(release=self.kernel, machine='aarch64'))
        self.uname.start()

    def tearDown(self):
        self.uname.stop()
        self.image.unlink(missing_ok=True)
        self.temporary.cleanup()
        os.chdir(self.original_cwd)

    def response(self):
        return subprocess.CompletedProcess([], 0, json.dumps(self.proof).encode(), b'')

    def admit(self):
        return subject._NativeBootstrapHelpers(self.library, self.pins)

    def assert_refused(self, reason=None, effect=None):
        checker = mock.Mock(side_effect=effect) if effect else mock.Mock(return_value=self.response())
        with mock.patch.object(subject, '_native_bootstrap_command', checker):
            with self.assertRaisesRegex((RuntimeError, OSError, ValueError), reason or '.'):
                with self.admit():
                    self.fail('invalid bootstrap was admitted')
        return checker

    def test_exact_four_and_real_boot_proof_reuse_without_writes(self):
        before = {p.name: (p.read_bytes(), p.stat()) for p in self.library.iterdir()}
        with mock.patch.object(subject, '_native_bootstrap_command', return_value=self.response()) as command:
            with self.admit() as proof:
                self.assertTrue(proof.active)
                for name in subject._NATIVE_BOOTSTRAP_NAMES:
                    subject._install_exact_source('scripts/lib/' + name,
                        self.library / name, 0o500, self.pins, bootstrap=proof)
                argv, seconds = command.call_args.args
                self.assertEqual(argv, ['/usr/bin/python3', '-I', '-B',
                    str(self.library / 'aegis_initrd_policy.py'), 'verify', '--boot', '--backend', 'classic'])
                self.assertEqual(seconds, 61)
        self.assertFalse(proof.active)
        self.assertEqual(set(before), {p.name for p in self.library.iterdir()})
        for name, (data, info) in before.items():
            self.assertEqual((self.library / name).read_bytes(), data)
            self.assertEqual((self.library / name).stat(), info)

    def test_amd64_kernel_admits_only_the_amd64_classic_profile(self):
        amd64 = 'initramfs-tools-0.142ubuntu25.8-amd64-local-v1'
        arm64 = 'initramfs-tools-0.142ubuntu25.8-arm64-local-v1'
        self.assertEqual(subject._NATIVE_CLASSIC_BOOT_PROFILES, {'aarch64': arm64, 'x86_64': amd64})
        self.uname.stop()
        try:
            with mock.patch.object(subject.os, 'uname',
                    return_value=types.SimpleNamespace(release=self.kernel, machine='x86_64')):
                self.assert_refused('boot_proof')
                self.proof['boot_profile'] = amd64
                with mock.patch.object(subject, '_native_bootstrap_command', return_value=self.response()):
                    with self.admit() as proof:
                        self.assertTrue(proof.active)
            with mock.patch.object(subject.os, 'uname',
                    return_value=types.SimpleNamespace(release=self.kernel, machine='aarch64')):
                self.assert_refused('boot_proof')
            for machine in ('riscv64', 'arm64', 'i686'):
                with self.subTest(machine=machine), mock.patch.object(subject.os, 'uname',
                        return_value=types.SimpleNamespace(release=self.kernel, machine=machine)):
                    self.assert_refused('architecture').assert_not_called()
        finally:
            self.uname.start()

    def test_missing_and_empty_library_need_no_boot_verifier(self):
        for file in self.library.iterdir():
            file.unlink()
        with mock.patch.object(subject, '_native_bootstrap_command') as command:
            with self.admit() as proof:
                self.assertFalse(proof.active)
            self.library.rmdir()
            with self.admit() as proof:
                self.assertFalse(proof.active)
            command.assert_not_called()

    def test_partial_roster_refused_before_command(self):
        (self.library / subject._NATIVE_BOOTSTRAP_NAMES[0]).unlink()
        self.assert_refused('roster').assert_not_called()

    def test_unknown_member_refused_before_command(self):
        (self.library / 'foreign.py').write_text('raise Exception("must not execute")')
        self.assert_refused('roster').assert_not_called()

    def test_wrong_modes_owners_links_and_bytes_refused(self):
        path = self.library / subject._NATIVE_BOOTSTRAP_NAMES[0]
        original = path.read_bytes()
        for mutation in ('mode', 'uid', 'gid', 'hardlink', 'bytes', 'empty', 'symlink'):
            with self.subTest(mutation=mutation):
                path.unlink()
                path.write_bytes(original)
                path.chmod(0o500)
                extra = self.root / 'extra'
                if mutation == 'mode': path.chmod(0o700)
                if mutation == 'uid': os.chown(path, 1234, 0)
                if mutation == 'gid': os.chown(path, 0, 1234)
                if mutation == 'hardlink': os.link(path, extra)
                if mutation == 'bytes': path.write_bytes(b'foreign')
                if mutation == 'empty': path.write_bytes(b'')
                if mutation == 'symlink':
                    path.rename(extra)
                    path.symlink_to(extra)
                self.assert_refused().assert_not_called()
                extra.unlink(missing_ok=True)

    def test_oversized_file_refused_before_read(self):
        path = self.library / subject._NATIVE_BOOTSTRAP_NAMES[0]
        with path.open('wb') as out: out.truncate((1 << 20) + 1)
        self.assert_refused('file_untrusted').assert_not_called()

    def test_source_pin_mismatch_refused_before_execution(self):
        self.pins['scripts/lib/' + subject._NATIVE_BOOTSTRAP_NAMES[0]] = '0' * 64
        self.assert_refused('source_mismatch').assert_not_called()

    def test_untrusted_directory_and_symlink_ancestry_refused(self):
        parent = self.library.parent
        parent.chmod(0o777)
        self.assert_refused('directory_untrusted').assert_not_called()
        parent.chmod(0o700)
        moved = self.root / 'moved'
        parent.rename(moved)
        parent.symlink_to(moved, target_is_directory=True)
        self.assert_refused().assert_not_called()

    def test_failed_or_malformed_verifier_refuses(self):
        for result in (subprocess.CompletedProcess([], 1, b'{}', b'failed'),
                       subprocess.CompletedProcess([], 0, b'', b''),
                       subprocess.CompletedProcess([], 0, b'invalid JSON', b''),
                       subprocess.CompletedProcess([], 0, b'[]', b'')):
            with self.subTest(result=result.returncode, raw=result.stdout):
                with mock.patch.object(subject, '_native_bootstrap_command', return_value=result):
                    with self.assertRaises((RuntimeError, ValueError)):
                        with self.admit(): self.fail('bad verifier admitted')

    def test_every_boot_proof_field_is_required_and_typed(self):
        for key in tuple(self.proof):
            with self.subTest(field=key):
                saved = self.proof.pop(key)
                self.assert_refused('boot_proof_refused')
                self.proof[key] = saved
        for key in ('image_profile_verified', 'boot_identity_verified'):
            saved = self.proof[key]
            self.proof[key] = 1
            self.assert_refused('boot_proof_refused')
            self.proof[key] = saved
        self.proof['initrd_sha256'] = '0' * 64
        self.assert_refused('boot_proof_refused')

    def test_file_mutation_during_boot_verifier_refused(self):
        def change(*_):
            (self.library / subject._NATIVE_BOOTSTRAP_NAMES[0]).write_bytes(b'changed')
            return self.response()
        self.assert_refused('file_changed', change)

    def test_directory_replacement_during_verifier_refused(self):
        def change(*_):
            self.library.rename(self.root / 'oldlib')
            self.library.mkdir()
            return self.response()
        self.assert_refused('directory_changed|path_changed', change)

    def test_ancestor_replacement_during_verifier_refused(self):
        def change(*_):
            self.library.parent.rename(self.root / 'oldhelpers')
            self.library.mkdir(parents=True)
            return self.response()
        self.assert_refused('directory_changed|path_changed', change)

    def test_image_mutation_during_verifier_refused(self):
        def change(*_):
            self.image.write_bytes(b'changed image')
            return self.response()
        self.assert_refused('file_changed', change)

    def test_new_member_during_verifier_refused(self):
        def change(*_):
            (self.library / 'foreign.py').write_bytes(b'foreign')
            return self.response()
        self.assert_refused('directory_changed|roster', change)

    def test_reuse_scope_and_closed_context_refused(self):
        name = subject._NATIVE_BOOTSTRAP_NAMES[0]
        source = 'scripts/lib/' + name
        with mock.patch.object(subject, '_native_bootstrap_command', return_value=self.response()):
            with self.admit() as proof:
                for a,b,c,d in ((source, self.library / name, 0o700, self.pins),
                                (source, self.library / name, 0o500, dict(self.pins)),
                                ('scripts/lib/foreign.py', self.library / name, 0o500, self.pins),
                                (source, self.root / name, 0o500, self.pins)):
                    with self.assertRaisesRegex(RuntimeError, 'reuse_refused'):
                        proof.reuse(a,b,c,d)
        with self.assertRaisesRegex(RuntimeError, 'reuse_refused'):
            proof.reuse(source, self.library / name, 0o500, self.pins)

    def test_final_readback_allows_only_declared_new_files(self):
        with mock.patch.object(subject, '_native_bootstrap_command', return_value=self.response()):
            with self.admit() as proof:
                (self.library / 'root-state.sh').write_bytes(b'inert own new helper')
                final = set(subject._NATIVE_BOOTSTRAP_NAMES) | {'root-state.sh'}
                proof.verify(final_roster=final)
                with self.assertRaisesRegex(RuntimeError, 'roster'):
                    proof.verify(final_roster=final - {'root-state.sh'})

    def test_mutation_after_early_reuse_refused_before_guardian(self):
        real_path = Path
        original_install = subject._install_exact_source
        calls = []
        def translated(value):
            return self.library.parent if value == '/usr/local/lib/aegis/helpers' else real_path(value)
        def install(source, destination, mode, pins, bootstrap=None):
            calls.append(source)
            if bootstrap is not None:
                return original_install(source, destination, mode, pins, bootstrap=bootstrap)
            if destination.parent == self.library:
                destination.write_bytes(b'inert fixture for newly installed file')
            if source == 'packaging/systemd/aegis-auto-trace-rollback.timer':
                (self.library / 'aegis_initrd_classic.py').write_bytes(b'changed after early reuse')
        with mock.patch.object(subject, 'Path', side_effect=translated), \
             mock.patch.object(subject, '_native_bootstrap_command', return_value=self.response()), \
             mock.patch.object(subject, '_install_exact_source', side_effect=install), \
             mock.patch.object(subject.subprocess, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'file_changed'):
                subject.install_passive_generic_guardian(self.root / 'worker', self.pins)
            run.assert_not_called()
        self.assertIn('packaging/systemd/aegis-auto-trace-rollback.timer', calls)
        self.assertEqual(calls[:len(subject._NATIVE_BOOTSTRAP_NAMES)], ['scripts/lib/' + n for n in subject._NATIVE_BOOTSTRAP_NAMES])
        self.assertEqual(calls.count('scripts/lib/aegis_initrd_classic.py'), 1)

    def test_default_foreign_install_still_refuses_without_overwrite(self):
        name = subject._NATIVE_BOOTSTRAP_NAMES[0]
        before = (self.library / name).read_bytes()
        with self.assertRaisesRegex(RuntimeError, 'foreign_install_refused'):
            subject._install_exact_source('scripts/lib/' + name, self.library / name, 0o500, self.pins)
        self.assertEqual((self.library / name).read_bytes(), before)

    def test_generic_admission_failure_creates_no_helpers_or_units(self):
        real_path = Path
        (self.library / subject._NATIVE_BOOTSTRAP_NAMES[0]).unlink()
        def translated(value):
            return self.library.parent if value == '/usr/local/lib/aegis/helpers' else real_path(value)
        with mock.patch.object(subject, 'Path', side_effect=translated), \
             mock.patch.object(subject, '_install_exact_source') as install, \
             mock.patch.object(subject.subprocess, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'roster'):
                subject.install_passive_generic_guardian(self.root / 'worker', self.pins)
            install.assert_not_called()
            run.assert_not_called()


class VerifierBounds(unittest.TestCase):
    def test_real_bounded_child_success(self):
        result = subject._native_bootstrap_command([sys.executable, '-I', '-B',
            '-c', 'print("bounded")'], 5)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b'bounded\n')

    def test_real_bounded_child_overflow_and_timeout(self):
        for code, seconds, reason in (
                ('import os; os.write(1,b"x"*65537)', 5, 'output_bound'),
                ('import os; os.write(2,b"x"*4097)', 5, 'output_bound'),
                ('import time; time.sleep(10)', 0.1, 'timeout')):
            with self.subTest(reason=reason, code=code):
                with self.assertRaisesRegex(RuntimeError, reason):
                    subject._native_bootstrap_command([sys.executable, '-I', '-B', '-c', code], seconds)


if __name__ == '__main__':
    unittest.main()
