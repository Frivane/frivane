#!/usr/bin/env python3
"""Source and rootless refusal controls for local-only volatile Cargo objects."""
import ast
import pwd
import errno
import json
import os
from pathlib import Path
import runpy
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

# Inert operator-site parameters for these fixtures (public export D-09).
os.environ['AEGIS_QA_GUEST_USER'] = 'qa-guest'
os.environ['AEGIS_QA_OPERATOR_HOME'] = '/home/qa-operator'
QA_GUEST_USER = 'qa-guest'
QA_GUEST_HOME = '/home/qa-guest.guest'
QA_HOME = '/home/qa-operator'

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "run-lane-r10.py"


class LocalTargetTests(unittest.TestCase):
    def setUp(self):
        self.module = runpy.run_path(str(SOURCE))
        self.helper = self.module["local_target_mount"]

    def test_hosted_lane_never_mounts_or_inspects_local_boundary(self):
        with mock.patch.dict(os.environ, {"AEGIS_AUTO_DISPOSABLE_CI": "github-hosted"}):
            with mock.patch.object(self.module["subprocess"], "run") as command:
                self.helper(Path("/tmp/aegis-auto-99999-1-build"), create=True)
                command.assert_not_called()

    def test_unsigned_local_boundary_refuses_before_mount(self):
        with mock.patch.dict(os.environ, {"AEGIS_AUTO_DISPOSABLE_CI": "lima-local-disposable"}):
            with mock.patch.object(self.module["sys"], "platform", "linux"):
                with mock.patch.object(self.module["runpy"], "run_path",
                                       return_value={"disposable_boundary":
                                                     lambda: (_ for _ in ()).throw(
                                                         RuntimeError("unsigned"))}):
                    with mock.patch.object(self.module["subprocess"], "run") as command:
                        with self.assertRaisesRegex(RuntimeError, "unsigned"):
                            self.helper(Path("/tmp/aegis-auto-99999-1-build"), create=True)
                        command.assert_not_called()

    def test_outside_frozen_build_name_refuses_before_mount(self):
        with mock.patch.dict(os.environ, {"AEGIS_AUTO_DISPOSABLE_CI": "lima-local-disposable"}):
            with mock.patch.object(self.module["sys"], "platform", "linux"):
                with mock.patch.object(self.module["runpy"], "run_path",
                                       return_value={"disposable_boundary": lambda: None}):
                    with mock.patch.object(self.module["subprocess"], "run") as command:
                        with self.assertRaisesRegex(RuntimeError, "local_tmpfs_build_path_refused"):
                            self.helper(Path("/tmp/not-a-frozen-build"), create=True)
                        command.assert_not_called()

    def test_local_build_mount_refuses_root_before_signed_boundary(self):
        with mock.patch.dict(os.environ, {"AEGIS_AUTO_DISPOSABLE_CI": "lima-local-disposable"}):
            with mock.patch.object(self.module["sys"], "platform", "linux"):
                with mock.patch.object(self.module["os"], "geteuid", return_value=0):
                    with mock.patch.object(self.module["runpy"], "run_path") as boundary:
                        with mock.patch.object(self.module["subprocess"], "run") as command:
                            with self.assertRaisesRegex(RuntimeError, "local_tmpfs_guest_role_required"):
                                self.helper(Path("/tmp/aegis-auto-99999-1-build"), create=True)
                            boundary.assert_not_called()
                            command.assert_not_called()

    def test_local_verification_refuses_nonroot_before_signed_boundary(self):
        with mock.patch.dict(os.environ, {"AEGIS_AUTO_DISPOSABLE_CI": "lima-local-disposable"}):
            with mock.patch.object(self.module["sys"], "platform", "linux"):
                with mock.patch.object(self.module["os"], "geteuid", return_value=1000):
                    with mock.patch.object(self.module["runpy"], "run_path") as boundary:
                        with mock.patch.object(self.module["subprocess"], "run") as command:
                            with self.assertRaisesRegex(RuntimeError, "local_tmpfs_guest_role_required"):
                                self.helper(Path("/tmp/aegis-auto-99999-1-build"))
                            boundary.assert_not_called()
                            command.assert_not_called()

    def test_frozen_branch_keeps_hosted_and_receipts_on_disk(self):
        source = SOURCE.read_text()
        tree = ast.parse(source)
        main = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "main")
        body = ast.get_source_segment(source, main)
        helper = next(node for node in tree.body
                      if isinstance(node, ast.FunctionDef)
                      and node.name == "local_target_mount")
        guarded = ast.get_source_segment(source, helper)
        self.assertLess(body.index("build.mkdir(mode=0o700, exist_ok=False)"),
                        body.index('stage(directory, "local-cargo-target-tmpfs", 45,'))
        self.assertLess(body.index('stage(directory, "local-cargo-target-tmpfs", 45,'),
                        body.index('stage(directory, "locked-all-feature-explicit-native-build"'))
        self.assertEqual(body.count("local_target_mount(Path(args.build_directory).absolute())"), 3)
        self.assertLess(guarded.index('controller["disposable_boundary"]()'),
                        guarded.index("target.mkdir(mode=0o700)"))
        self.assertIn('!= "lima-local-disposable"', guarded)
        self.assertIn('"nosuid", "nodev"', guarded)
        self.assertIn('"local-target-tmpfs.json"', guarded)
        self.assertIn('capacity.f_blocks * capacity.f_frsize != LOCAL_TARGET_BYTES', guarded)
        self.assertIn('memory["SwapTotal"] != 0', guarded)
        self.assertIn('mounted.st_dev == info.st_dev', guarded)
        self.assertIn('json.loads(proof.read_text()) != receipt', guarded)
        self.assertNotIn('umount', guarded)

    def test_mount_failure_has_bounded_receipt_and_retained_sanitized_proof(self):
        run_id = str(time.time_ns())
        prefix = Path('/tmp') / f'aegis-auto-{run_id}-1'
        stage_dir = Path(str(prefix) + '-build-receipts')
        build_dir = Path(str(prefix) + '-build')
        stage_dir.mkdir(mode=0o700)
        build_dir.mkdir(mode=0o700)
        destination = Path(tempfile.mkdtemp(prefix='aegis-tmpfs-retain-'))
        shutil.rmtree(destination)
        try:
            with mock.patch.dict(self.module['local_target_mount_stage'].__globals__, {'local_target_mount':
                                               mock.Mock(side_effect=RuntimeError(
                                                   'local_tmpfs_mount_refused'))}):
                with self.assertRaisesRegex(RuntimeError, 'local_tmpfs_mount_refused'):
                    self.module['stage'](stage_dir, 'local-cargo-target-tmpfs', 45,
                        lambda: self.module['local_target_mount_stage'](
                            Path(str(prefix) + '-build')))
            receipt = json.loads((stage_dir/'local-cargo-target-tmpfs.receipt.json').read_text())
            self.assertEqual(receipt['status'], 'failed')
            self.assertEqual(receipt['bound_seconds'], 45)
            self.assertIs(receipt['release_acceptance'], False)
            stderr = (stage_dir/'local-cargo-target-tmpfs.stderr').read_text()
            self.assertIn('local_tmpfs_mount_refused', stderr)
            collector = runpy.run_path(str(HERE/'retain-failed-diagnostics.py'))
            argv = [str(HERE/'retain-failed-diagnostics.py'), '--run-id', run_id,
                    '--attempt', '1', '--runner-uid', str(os.getuid()),
                    '--destination', str(destination)]
            with mock.patch.object(sys, 'argv', argv):
                collector['main']()
            retained = json.loads((destination/'retained-allowlist.json').read_text())
            names = {row['name'] for row in retained['retained']}
            self.assertIn('build-receipts--local-cargo-target-tmpfs.receipt.json', names)
            self.assertIn('build-receipts--local-cargo-target-tmpfs.stderr', names)
            self.assertNotIn('build--cargo-target', names)
        finally:
            shutil.rmtree(stage_dir)
            shutil.rmtree(build_dir)
            shutil.rmtree(destination, ignore_errors=True)

    def test_retainer_keeps_mount_proof_without_compiled_artifact(self):
        run_id = str(time.time_ns())
        build_dir = Path(f'/tmp/aegis-auto-{run_id}-1-build')
        build_dir.mkdir(mode=0o700)
        (build_dir/'local-target-tmpfs.json').write_text(
            json.dumps({'schema': 'aegis_r10_local_tmpfs_target_v1',
                        'release_acceptance': False}) + '\n')
        target = build_dir/'cargo-target'
        target.mkdir()
        (target/'binary').write_bytes(b'not retained')
        destination = Path(tempfile.mkdtemp(prefix='aegis-tmpfs-retain-'))
        shutil.rmtree(destination)
        try:
            collector = runpy.run_path(str(HERE/'retain-failed-diagnostics.py'))
            argv = [str(HERE/'retain-failed-diagnostics.py'), '--run-id', run_id,
                    '--attempt', '1', '--runner-uid', str(os.getuid()),
                    '--destination', str(destination)]
            with mock.patch.object(sys, 'argv', argv):
                collector['main']()
            manifest = json.loads((destination/'retained-allowlist.json').read_text())
            self.assertEqual([row['name'] for row in manifest['retained']],
                             ['build--local-target-tmpfs.json'])
            self.assertFalse((destination/'build--cargo-target').exists())
        finally:
            shutil.rmtree(build_dir)
            shutil.rmtree(destination, ignore_errors=True)


class FsyncRecorder:
    def __init__(self, fail_inode=None):
        self.real = os.fsync
        self.synced = []
        self.fail_inode = fail_inode

    def __call__(self, fd):
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) == self.fail_inode:
            raise OSError(errno.EIO, 'injected')
        self.synced.append((info.st_dev, info.st_ino))
        return self.real(fd)


def inode(path):
    info = os.lstat(path)
    return info.st_dev, info.st_ino


class LaneStageDurabilityTests(unittest.TestCase):
    """A refused guest stage keeps its closed reason across a forced Stop."""

    def setUp(self):
        self.lane = runpy.run_path(str(SOURCE))
        self.scratch = tempfile.TemporaryDirectory(prefix='aegis-stage-durable-')
        self.directory = Path(self.scratch.name) / 'stage'
        self.directory.mkdir(mode=0o700)

    def tearDown(self):
        self.scratch.cleanup()

    def receipt(self):
        return json.loads((self.directory / 'exact-root-filesystem39.receipt.json').read_text())

    def run_stage(self, operation, recorder):
        with mock.patch.object(self.lane['os'], 'fsync', recorder):
            return self.lane['stage'](self.directory, 'exact-root-filesystem39', 900, operation)

    def test_refusal_code_is_in_fsynced_receipt_after_fsynced_logs(self):
        recorder = FsyncRecorder()

        def refused():
            print('{"active_test_index": 35}')
            raise RuntimeError('trusted_installer_archive_refused')
        with self.assertRaisesRegex(RuntimeError, '^trusted_installer_archive_refused$'):
            self.run_stage(refused, recorder)
        value = self.receipt()
        self.assertEqual(value['status'], 'failed')
        self.assertEqual(value['reason'], 'trusted_installer_archive_refused')
        self.assertIs(value['release_acceptance'], False)
        out = inode(self.directory / 'exact-root-filesystem39.stdout')
        err = inode(self.directory / 'exact-root-filesystem39.stderr')
        receipt = inode(self.directory / 'exact-root-filesystem39.receipt.json')
        directory = inode(self.directory)
        for item in (out, err, receipt, directory):
            self.assertIn(item, recorder.synced)
        order = recorder.synced
        self.assertLess(max(order.index(out), order.index(err)), order.index(receipt))
        self.assertLess(order.index(receipt), len(order) - order[::-1].index(directory))
        self.assertLessEqual(
            (self.directory / 'exact-root-filesystem39.receipt.json').stat().st_size, 4096)

    def test_open_error_text_and_paths_never_reach_receipt(self):
        for error, token in ((OSError(errno.ENOENT, 'gone', (QA_GUEST_HOME + '/x')),
                              'FileNotFoundError'),
                             (RuntimeError('not a closed code: /tmp/x'), 'RuntimeError'),
                             (KeyboardInterrupt(), 'KeyboardInterrupt')):
            with self.subTest(token=token):
                self.tearDown()
                self.setUp()

                def failing():
                    raise error
                with self.assertRaises(type(error)):
                    self.run_stage(failing, FsyncRecorder())
                raw = (self.directory / 'exact-root-filesystem39.receipt.json').read_text()
                self.assertEqual(json.loads(raw)['reason'], token)
                self.assertNotIn('/', raw)

    def test_passing_stage_has_null_reason_and_same_contract(self):
        self.run_stage(lambda: print('{}'), FsyncRecorder())
        value = self.receipt()
        self.assertEqual(value['status'], 'pass')
        self.assertIsNone(value['reason'])
        self.assertEqual(set(value), {'status', 'bound_seconds', 'elapsed_seconds',
                                      'stdout_sha256', 'stderr_sha256', 'reason',
                                      'release_acceptance'})

    def test_log_fsync_failure_never_masks_refusal_or_receipt(self):
        recorder = FsyncRecorder()

        def refused():
            recorder.fail_inode = inode(self.directory / 'exact-root-filesystem39.stdout')
            raise RuntimeError('trusted_installer_archive_refused')
        with self.assertRaisesRegex(RuntimeError, '^trusted_installer_archive_refused$'):
            self.run_stage(refused, recorder)
        self.assertNotIn(recorder.fail_inode, recorder.synced)
        self.assertEqual(self.receipt()['reason'], 'trusted_installer_archive_refused')


if __name__ == "__main__":
    unittest.main()
