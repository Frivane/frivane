#!/usr/bin/env python3
"""Classic inverse failure: verified recovery never turns a rebuild failure green.

The nonbooted model reuses the predecessor fixture's synthetic root metadata;
RootClassicRestore repeats these cases with real root-owned files on the builder.
mkinitramfs is always substituted. No test here boots an image or invokes root.
"""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import public_initrd_fixtures as fixtures
import test_initrd_classic_predecessor as predecessor

p, c = fixtures.p, predecessor.c
FAILURE = 'mkinitramfs: declared rebuild failure'


class FailureCases:
    def active(self):
        c.apply(opt_in=True)
        self.kernel = self.tx.kernels[0]
        self.image = self.tx.boot / ('initrd.img-' + self.kernel)
        self.before = {k: (self.tx.boot / ('initrd.img-' + k)).read_bytes() for k in self.tx.kernels}

    def failing_builder(self, argv, **kwargs):
        self.assertEqual(argv[:4], ['/usr/bin/nice', '-n', '10', '/usr/sbin/mkinitramfs'])
        Path(argv[argv.index('-o') + 1]).write_bytes(b'partial image, never booted')
        kwargs['stderr'].write(b'prefix ' * 100 + FAILURE.encode() + b'\n')
        return subprocess.CompletedProcess(argv, 1)

    def refuse(self, pattern):
        with mock.patch.object(c.subprocess, 'run', side_effect=self.failing_builder):
            with self.assertRaisesRegex(ValueError, pattern) as error:
                c.uninstall()
        self.assertIn(FAILURE, str(error.exception), 'stderr tail lost')
        self.assertEqual(self.tx.manifest()['phase'], 'uninstalling')

    def test_failed_rebuild_restores_verified_original_but_still_refuses(self):
        self.active()
        self.refuse('classic verified original restored; uninstall refused, retry required')
        self.assertEqual(self.image.read_bytes(), self.originals[self.kernel],
                         'verified original was not restored after failed classic rebuild')
        self.assertEqual(list(self.tx.boot.glob('.aegis-classic-normal-*')), [])
        self.assertNotIn(self.kernel, self.tx.manifest().get('uninstall_images', {}))
        self.assertEqual((self.tx.boot / ('initrd.img-' + self.tx.kernels[1])).read_bytes(),
                         self.before[self.tx.kernels[1]])

    def test_missing_backup_record_or_file_never_becomes_success(self):
        self.active()
        value = self.tx.manifest()
        del value['backups'][self.kernel]
        p.save_manifest(value)
        self.refuse('classic original restore refused')
        self.assertEqual(self.image.read_bytes(), self.before[self.kernel])

    def test_missing_backup_file_keeps_previous_image_and_failure(self):
        self.active()
        Path(self.tx.manifest()['backups'][self.kernel]['path']).unlink()
        self.refuse('classic original restore refused')
        self.assertEqual(self.image.read_bytes(), self.before[self.kernel])

    def test_backup_hash_mismatch_is_not_installed(self):
        self.active()
        backup = Path(self.tx.manifest()['backups'][self.kernel]['path'])
        backup.write_bytes(backup.read_bytes().replace(b'nonbooted storage canary', b'X' * 24))
        self.refuse('classic original restore refused')
        self.assertEqual(self.image.read_bytes(), self.before[self.kernel])

    def test_backup_changed_between_hash_and_staging_refuses(self):
        self.active()
        backup = Path(self.tx.manifest()['backups'][self.kernel]['path'])
        archive = p.archive_entries
        def changed(path, **kwargs):
            entries = archive(path, **kwargs)
            if Path(path) == backup:
                backup.write_bytes(backup.read_bytes().replace(b'nonbooted storage canary', b'X' * 24))
            return entries
        with mock.patch.object(p, 'archive_entries', side_effect=changed):
            self.refuse('staged original initrd differs')
        self.assertEqual(self.image.read_bytes(), self.before[self.kernel])

    def test_matching_hash_does_not_authorize_classic_policy_residue(self):
        self.active()
        value = self.tx.manifest()
        record = value['backups'][self.kernel]
        entries = p.archive_entries(Path(record['path']))
        raw = fixtures.cpio([(name, item['data'], item['mode']) for name, item in entries.items()]
                           + [(p.CLASSIC_GATE_HELPER[1:], b'never executed', fixtures.REG)])
        Path(record['path']).write_bytes(raw)
        record['sha256'] = hashlib.sha256(raw).hexdigest()
        p.save_manifest(value)
        self.refuse('retained owned policy or lost modules')
        self.assertEqual(self.image.read_bytes(), self.before[self.kernel])

    def test_retry_with_a_clean_normal_image_can_finish(self):
        self.active()
        self.refuse('uninstall refused, retry required')
        def normal(kernel):
            path = self.tx.boot / ('.retry-' + kernel)
            path.write_bytes(self.originals[kernel])
            path.chmod(0o600)
            return path
        with mock.patch.object(c, 'build_normal', side_effect=normal):
            c.uninstall()
        self.assertEqual(self.tx.manifest()['phase'], 'removed')
        self.assertTrue(all((self.tx.boot / ('initrd.img-' + k)).read_bytes() == raw
                            for k, raw in self.originals.items()))

    def test_exact_pre_fix_source_owner_can_use_the_inverse(self):
        self.active()
        # This source pair shipped with the package-path hook. Install that
        # whole generation; a current hook plus an old stamp is not an owner.
        predecessor.install_previous_generation(
            self,
            ('96703ae897b2481d6528e9a9dc7d1964ba45cb574ca18db532b844085dd07404',
             '9e8caca03a4e0516139cc85c57d304fb542fdf6afd58baaf1e61098c8c535923'))
        self.refuse('classic verified original restored; uninstall refused, retry required')
        self.assertEqual(self.image.read_bytes(), self.originals[self.kernel])

    def test_preexisting_candidate_is_not_deleted_when_exclusive_create_refuses(self):
        self.active()
        candidate = self.tx.boot / ('.aegis-classic-normal-' + self.kernel + '-' + 'ab' * 8)
        candidate.write_bytes(b'pre-existing candidate, not owned by this builder')
        with mock.patch.object(c.os, 'urandom', return_value=b'\xab' * 8), \
                mock.patch.object(c, 'INVERSE_TOKEN', None):
            with self.assertRaises(FileExistsError):
                c.build_normal(self.kernel)
        self.assertEqual(candidate.read_bytes(), b'pre-existing candidate, not owned by this builder')

    def test_ordinary_failure_keeps_stream_private_and_retains_candidate(self):
        self.active()
        with mock.patch.object(c.subprocess, 'run', side_effect=self.failing_builder):
            with self.assertRaisesRegex(ValueError, 'classic build refused; private diagnostics') as error:
                c.build_normal(self.kernel)
        self.assertNotIn(FAILURE, str(error.exception))
        candidates = list(self.tx.boot.glob('.aegis-classic-normal-*'))
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0].stat().st_mode & 0o777, 0o600)
        logs = list(p.BACKUP.glob('classic-build-*'))
        self.assertEqual(len(logs), 1)
        self.assertIn(FAILURE.encode(), (logs[0] / 'stderr').read_bytes())
        self.assertEqual(logs[0].stat().st_mode & 0o777, 0o700)

    def test_partial_uninstall_can_rollback_and_reapply_without_admitting_this_boot(self):
        self.active()
        old = self.tx.manifest()
        self.refuse('uninstall refused, retry required')
        self.assertTrue(all(not path.exists() for path in c.owned_policy_files()))
        try:
            result = c.rollback()
        except ValueError as error:
            self.fail('classic partial uninstall cannot roll back: ' + str(error))
        self.assertEqual(result['status'], 'rolled_back')
        self.assertEqual(self.tx.manifest()['phase'], 'rolled_back')
        for kernel, raw in self.originals.items():
            self.assertEqual((self.tx.boot / ('initrd.img-' + kernel)).read_bytes(), raw)
            self.assertEqual(Path(old['backups'][kernel]['path']).read_bytes(), raw)
        self.assertEqual(c.apply(opt_in=True)['status'], 'reboot_required')
        current = self.tx.manifest()
        self.assertEqual(current['phase'], 'awaiting_reboot')
        p.verify_ownership(current)
        for kernel, record in current['images'].items():
            self.assertNotEqual(record['nonce'], old['images'][kernel]['nonce'])
            self.assertEqual(Path(current['backups'][kernel]['path']).read_bytes(), self.originals[kernel])
        with self.assertRaisesRegex(ValueError, 'requires a new boot'):
            record = current['images'][self.kernel]
            p.verify_boot_identity(self.kernel, record['sha256'], record['nonce'],
                                   profile=p.owner_profile(current))


class NonbootedClassicRestore(FailureCases, unittest.TestCase):
    setUp = predecessor.ClassicPredecessor.setUp


@unittest.skipUnless(os.geteuid() == 0, 'real root-owned classic transaction fixtures required')
class RootClassicRestore(FailureCases, unittest.TestCase):
    setUp = fixtures.ClassicTransactions.setUp


class BuilderDiagnosticTail(unittest.TestCase):
    def test_only_bounded_printable_inverse_tail_is_exposed(self):
        with tempfile.TemporaryDirectory() as directory:
            logs = Path(directory)
            (logs / 'stderr').write_bytes(b'outside-tail-canary\n' + b'x' * 500
                                        + b'\nmodule fixture\x1b\x00\nlast line\tend\n')
            tail = c._build_stderr(logs)
        self.assertNotIn('outside-tail-canary', tail)
        self.assertTrue(all(ch.isprintable() for ch in tail))
        self.assertIn('module fixture last line end', tail)
        self.assertLessEqual(len(tail), 400)


if __name__ == '__main__':
    unittest.main()
