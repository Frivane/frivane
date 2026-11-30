#!/usr/bin/env python3
"""Inert regression checks for durable, closed-code R10 Cargo diagnostics."""

# Explicit synthetic endpoints for these offline source contracts.
import runpy as _fleet_runpy
from pathlib import Path as _FleetPath
_fleet_root = next(p for p in _FleetPath(__file__).resolve().parents
                   if (p / 'scripts/tests/fleet_fixture_env.py').is_file())
_fleet_import = _fleet_runpy.run_path(str(_fleet_root / 'scripts/tests/fleet_fixture_env.py'))[
    'install'](globals(), extra={'AEGIS_FLEET_INFRA_6_HOST': '203.0.113.216'})

import ast
import hashlib
import importlib.util
import json
import os
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


source = Path(__file__).with_name('run-installer-auto-native-ci-r10.py')
spec = importlib.util.spec_from_file_location('installer_auto_native_r10', source)
subject = importlib.util.module_from_spec(spec)
spec.loader.exec_module(subject)


class CargoDiagnosticsTests(unittest.TestCase):
    def private_directory(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        root.chmod(0o700)
        return root

    def test_bounded_output_and_closed_code_receipt_are_durable(self):
        root = self.private_directory()
        out = root / 'cargo-build.stdout'
        err = root / 'cargo-build.stderr'
        for path, data in ((out, b'compiler stdout\n'), (err, b'compiler stderr\n')):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
        actual_fsync = os.fsync
        synced = []

        def record_fsync(fd):
            synced.append(fd)
            actual_fsync(fd)

        with mock.patch.object(subject.os, 'fsync', side_effect=record_fsync):
            hashes = subject.sync_cargo_outputs(root, out, err, 1024)
            subject.cargo_failure_receipt(root, 'cargo-build', 'nonzero_exit',
                                          101, True, True, False, False, hashes)
        self.assertEqual(len(synced), 5)  # Both outputs, directory, receipt, directory.
        receipt = root / 'cargo-build.failure.json'
        self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
        record = json.loads(receipt.read_text())
        self.assertEqual(record['returncode'], 101)
        self.assertEqual(record['reason'], 'nonzero_exit')
        self.assertEqual(record['stdout_sha256'], hashlib.sha256(out.read_bytes()).hexdigest())
        self.assertEqual(record['stderr_sha256'], hashlib.sha256(err.read_bytes()).hexdigest())
        self.assertNotIn('compiler stdout', receipt.read_text())
        self.assertNotIn('compiler stderr', receipt.read_text())
        with self.assertRaises(FileExistsError):
            subject.cargo_failure_receipt(root, 'cargo-build', 'nonzero_exit',
                                          101, True, True, False, False, hashes)
        with self.assertRaisesRegex(RuntimeError, 'owned_cargo_diagnostic_code_refused'):
            subject.cargo_failure_receipt(root, 'cargo-build', 'compiler stderr',
                                          101, True, True, False, False, hashes)

    @unittest.skipUnless(sys.platform == 'linux', 'owned process observation needs /proc')
    def test_nonzero_owned_cargo_child_retains_failure_receipt(self):
        root = self.private_directory()
        with self.assertRaisesRegex(RuntimeError, 'command_failed_or_unclosed'):
            subject.owned(['/bin/sh', '-c', 'printf diagnostic >&2; exit 17'],
                          root, 'cargo-metadata', 5, 1024, {'PATH': '/usr/bin:/bin'})
        record = json.loads((root / 'cargo-metadata.failure.json').read_text())
        self.assertEqual(record['returncode'], 17)
        self.assertEqual(record['reason'], 'nonzero_exit')
        self.assertTrue(record['closed'] and record['reaped'])
        self.assertFalse(record['custody_lost'] or record['interrupted'])
        self.assertEqual(record['stderr_sha256'],
                         hashlib.sha256(b'diagnostic').hexdigest())
        self.assertNotIn('diagnostic', json.dumps(record))

    @unittest.skipUnless(sys.platform == 'linux', 'owned process observation needs /proc')
    def test_deadline_retains_specific_reason_after_child_cleanup(self):
        root = self.private_directory()
        with self.assertRaisesRegex(RuntimeError, 'deadline'):
            subject.owned(['/bin/sleep', '5'], root, 'cargo-build', 0.02,
                          1024, {'PATH': '/usr/bin:/bin'})
        record = json.loads((root / 'cargo-build.failure.json').read_text())
        self.assertEqual(record['reason'], 'deadline')
        self.assertTrue(record['closed'] and record['reaped'])
        self.assertFalse(record['custody_lost'])


class RefusalDurabilityTests(unittest.TestCase):
    """r13 lost its stage-arm refusal to the host-forced Stop."""

    def test_refusal_token_is_closed_code_only(self):
        token = subject.refusal_token
        self.assertEqual(token(RuntimeError('trusted_installer_archive_refused')),
                         'trusted_installer_archive_refused')
        self.assertEqual(token(RuntimeError('free text /tmp/x')), 'RuntimeError')
        self.assertEqual(token(RuntimeError('')), 'RuntimeError')
        self.assertEqual(token(OSError(2, 'gone', '/root/x')), 'FileNotFoundError')
        self.assertEqual(token(ValueError('trusted_installer_archive_refused')), 'ValueError')

    def test_native_handler_records_first_refusal_before_aggregate_save(self):
        tree = ast.parse(source.read_text())
        main = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == 'main')
        handlers = [handler for node in ast.walk(main) if isinstance(node, ast.Try)
                    for handler in node.handlers
                    if any(isinstance(item, ast.Assign) and any(
                        isinstance(target, ast.Subscript)
                        and isinstance(target.slice, ast.Constant)
                        and target.slice.value == 'refusal_code' for target in item.targets)
                        for item in handler.body)]
        self.assertEqual(len(handlers), 1)
        handler = handlers[0]
        self.assertEqual(ast.unparse(handler.type), 'Exception')
        self.assertEqual(handler.name, 'error')
        self.assertIn("result['refusal_code'] = refusal_token(error)",
                      [ast.unparse(item) for item in handler.body])
        self.assertIsInstance(handler.body[-1], ast.Raise)

    def private_directory(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        root.chmod(0o700)
        return root

    def test_stage_arm_output_sync_is_best_effort_and_ordered(self):
        root = self.private_directory()
        out, err = root / 'fulltun-v2-stage-arm.stdout', root / 'fulltun-v2-stage-arm.stderr'
        out.write_bytes(b'x')
        synced = []
        real = os.fsync

        def recording(fd):
            info = os.fstat(fd)
            synced.append(info.st_ino)
            if info.st_ino == out.stat().st_ino:
                raise OSError(5, 'injected')
            return real(fd)
        with mock.patch.object(subject.os, 'fsync', side_effect=recording):
            subject.sync_stage_arm_outputs(root, out, err)
        self.assertEqual(synced, [out.stat().st_ino, root.stat().st_ino])

    @unittest.skipUnless(sys.platform == 'linux', 'owned process observation needs /proc')
    def test_owned_fulltun_logs_are_fsynced_after_group_closure(self):
        root = self.private_directory()
        synced = []
        real = os.fsync

        def recording(fd):
            synced.append(os.fstat(fd).st_ino)
            return real(fd)
        with mock.patch.object(subject.os, 'fsync', side_effect=recording):
            with self.assertRaisesRegex(RuntimeError, 'command_failed_or_unclosed'):
                subject.owned(['/bin/sh', '-c', 'printf refused >&2; exit 3'], root,
                              'fulltun-v2-stage-arm', 5, 1024, {'PATH': '/usr/bin:/bin'})
        for name in ('fulltun-v2-stage-arm.stdout', 'fulltun-v2-stage-arm.stderr'):
            self.assertIn((root / name).stat().st_ino, synced)
        self.assertIn(root.stat().st_ino, synced)
        self.assertFalse((root / 'fulltun-v2-stage-arm.failure.json').exists())


class FailureEvidenceDurabilityTests(unittest.TestCase):
    """r15 #36: the forced Stop discarded the typed error and journal tail."""

    def private_directory(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        root.chmod(0o700)
        return root

    def function(self, name):
        tree = ast.parse(source.read_text())
        return next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == name)

    def test_failure_durability_is_bounded_ordered_and_never_raises(self):
        root, directory = self.private_directory(), self.private_directory()
        for base in (root, directory):
            for name in ('test-35.stdout', 'test-35.stderr', 'aggregate-receipt.json'):
                (base / name).write_bytes(b'secret-log-body')
            (base / 'nested').mkdir()
            (base / 'nested' / 'inner.log').write_bytes(b'x')
            (base / 'link').symlink_to(base / 'test-35.stdout')
        wanted = {(base / name).stat().st_ino for base in (root, directory)
                  for name in ('test-35.stdout', 'test-35.stderr', 'aggregate-receipt.json')}
        nested = {(base / 'nested' / 'inner.log').stat().st_ino for base in (root, directory)}
        for failure in (None, RuntimeError('deadline'),
                        subprocess.TimeoutExpired(['journalctl'], 10)):
            with self.subTest(failure=type(failure).__name__):
                receipt = root / 'failure-durability.json'
                if receipt.exists():
                    receipt.unlink()
                synced, calls = [], []
                real = os.fsync

                def recording(fd):
                    synced.append(os.fstat(fd).st_ino)
                    return real(fd)

                def owned(argv, base, label, seconds, limit, env):
                    calls.append((argv, base, label, seconds, env))
                    if failure is not None:
                        raise failure
                    return base / (label + '.stdout'), base / (label + '.stderr')
                with mock.patch.object(subject.os, 'fsync', side_effect=recording), \
                        mock.patch.object(subject, 'owned', side_effect=owned), \
                        mock.patch('sys.stdout') as stdout:
                    record = subject.durable_failure_evidence(root, directory)
                stdout.write.assert_not_called()
                self.assertTrue(wanted <= set(synced))
                self.assertFalse(nested & set(synced))
                self.assertIn(root.stat().st_ino, synced)
                self.assertIn(directory.stat().st_ino, synced)
                self.assertEqual([call[0] for call in calls],
                                 [['/usr/bin/journalctl', '--sync'], ['/usr/bin/sync']])
                self.assertTrue(all(call[1] == root and call[3] <= 10 and
                                    call[4] == {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}
                                    for call in calls))
                self.assertEqual(len({call[2] for call in calls}), 2)
                saved = json.loads(receipt.read_text())
                self.assertEqual(saved, record)
                self.assertEqual(saved['schema'], 'aegis_auto_native_failure_durability_v1')
                self.assertEqual(saved['files_synced'], 6)
                self.assertEqual(saved['sync_errors'], 2)  # the two symlinks are not followed
                code = {None: 'ok', 'RuntimeError': 'deadline',
                        'TimeoutExpired': 'TimeoutExpired'}[
                            None if failure is None else type(failure).__name__]
                self.assertEqual((saved['journal_sync'], saved['filesystem_sync']), (code, code))
                self.assertIs(saved['release_acceptance'], False)
                self.assertNotIn('secret-log-body', receipt.read_text())

        class OuterBound(BaseException):
            pass
        (root / 'failure-durability.json').unlink()
        with mock.patch.object(subject, 'owned', side_effect=OuterBound()):
            with self.assertRaises(OuterBound):
                subject.durable_failure_evidence(root, directory)

    def test_native_failure_path_runs_durability_after_aggregate_save(self):
        main = self.function('main')
        saving = [node for node in ast.walk(main) if isinstance(node, ast.Try) and
                  "save(root / 'aggregate-receipt.json', result)" in
                  [ast.unparse(item) for item in node.body]]
        self.assertEqual(len(saving), 1)
        final = ast.unparse(ast.Module(body=saving[0].finalbody, type_ignores=[]))
        self.assertIn("if result['status'] != 'pass_filesystem_only':\n"
                      "        durable_failure_evidence(root, directory)", final)
        self.assertLess(final.index('qa_relay.close()'),
                        final.index('durable_failure_evidence(root, directory)'))
        body = ast.unparse(self.function('durable_failure_evidence'))
        self.assertNotIn('print(', body)
        self.assertNotIn('BaseException', body)

    def test_every_owned_log_is_synced_after_closure(self):
        owned = self.function('owned')
        top = [ast.unparse(item) for item in owned.body]
        self.assertIn('sync_stage_arm_outputs(directory, out, err)', top)
        nested = [node for node in ast.walk(owned) if isinstance(node, ast.If) and
                  'sync_stage_arm_outputs' in ast.unparse(node)]
        self.assertEqual([], nested)

    @unittest.skipUnless(sys.platform == 'linux', 'owned process observation needs /proc')
    def test_owned_selector_logs_are_fsynced_after_group_closure(self):
        root = self.private_directory()
        synced = []
        real = os.fsync

        def recording(fd):
            synced.append(os.fstat(fd).st_ino)
            return real(fd)
        with mock.patch.object(subject.os, 'fsync', side_effect=recording):
            with self.assertRaisesRegex(RuntimeError, 'command_failed_or_unclosed'):
                subject.owned(['/bin/sh', '-c', 'printf panicked >&2; exit 101'], root,
                              'test-35', 5, 1024, {'PATH': '/usr/bin:/bin'})
        for name in ('test-35.stdout', 'test-35.stderr'):
            self.assertIn((root / name).stat().st_ino, synced)
        self.assertIn(root.stat().st_ino, synced)



_fleet_import.stop()

if __name__ == '__main__':
    unittest.main()
