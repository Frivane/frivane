#!/usr/bin/env python3
"""Apply after a part-way initrd uninstall must be a typed refusal.

The transaction fixture is the one in test_initrd_policy. These cases are
imported there so the existing root step (discover -p test_initrd_policy.py)
runs them. They do not weaken ownership checks: without real or substituted
root the class stays skipped, the same way as the fixture itself.
"""
import contextlib
import errno
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))


def _command_freeze(root):
    """Policy bytes after main, ignoring the lock main creates before the action."""
    rows = []
    for path in sorted(root.rglob('*'), key=lambda item: item.as_posix()):
        if path.name == 'initrd-policy.lock':
            continue
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            rows.append((rel, 'symlink', os.readlink(path)))
        elif path.is_dir():
            rows.append((rel, 'dir', stat.S_IMODE(path.stat().st_mode)))
        elif path.is_file():
            info = path.stat()
            rows.append((rel, 'file', info.st_mtime_ns, stat.S_IMODE(info.st_mode), path.read_bytes()))
        else:
            rows.append((rel, 'other'))
    return tuple(rows)


def _freeze(root):
    rows = []
    for path in sorted(root.rglob('*'), key=lambda item: item.as_posix()):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            rows.append((rel, 'symlink', os.readlink(path)))
        elif path.is_file():
            info = path.stat()
            rows.append((rel, 'file', path.read_bytes(), info.st_mtime_ns, info.st_mode))
        else:
            info = path.stat()
            rows.append((rel, 'dir', info.st_mtime_ns, info.st_mode))
    return tuple(rows)


@contextlib.contextmanager
def separate_boot(boot):
    """Stock Ubuntu images keep /boot on its own filesystem (25 Nov, 24.04 guest)."""
    def crossing(real):
        def call(source, target, **kwargs):
            if 'src_dir_fd' not in kwargs and (
                    Path(source).is_relative_to(boot) != Path(target).is_relative_to(boot)):
                raise OSError(errno.EXDEV, 'Invalid cross-device link')
            return real(source, target, **kwargs)
        return call

    with contextlib.ExitStack() as stack:
        for name in ('replace', 'rename', 'link'):
            stack.enter_context(mock.patch.object(os, name, side_effect=crossing(getattr(os, name))))
        yield


def plant_refused(boot, kernel):
    """Every quarantined name one host can carry, with the metadata that got it refused."""
    stem, removed = 'initrd.img-' + kernel + '.aegis-refused', 'initrd.img-6.8.0-1-generic.aegis-refused'
    rows = {stem: b'quarantined image', stem + '-' + '0a' * 8: b'earlier quarantined image',
            removed: b'image of a kernel that is no longer installed'}
    for name, raw in rows.items():
        (boot / name).write_bytes(raw)
        (boot / name).chmod(0o664)
    os.link(boot / removed, boot.parent / 'second-name')
    os.symlink('absent', boot / (stem + '-' + '0b' * 8))
    (boot / 'initrd.img-kept.aegis-refused-by-admin').write_bytes(b'foreign')
    return rows


def assert_retained(case, boot, backup, kernel, rows):
    left = sorted(path.name for path in boot.iterdir() if 'aegis-refused' in path.name)
    case.assertEqual(left, ['initrd.img-kept.aegis-refused-by-admin'])
    kept = [path for path in backup.iterdir() if '.refused-' in path.name]
    case.assertEqual({path.read_bytes() for path in kept}, set(rows.values()))
    case.assertEqual({stat.S_IMODE(path.stat().st_mode) for path in kept}, {0o600})
    case.assertEqual(sum(path.name.startswith(kernel + '.refused-') for path in kept) >= 2, True)
    case.assertEqual(list(backup.glob('*.incomplete')), [])


def quarantined_image_is_retained(case, boot, backup, kernel, uninstall):
    rows = plant_refused(boot, kernel)
    with separate_boot(boot), contextlib.redirect_stdout(io.StringIO()):
        uninstall()
    assert_retained(case, boot, backup, kernel, rows)


def interrupted_retention_resumes(case, policy, boot, backup, kernel, uninstall):
    """Cut the removal before, during and after each copy; nothing is lost or bootable."""
    rows = plant_refused(boot, kernel)
    quarantined = set(rows.values())

    def whole():
        bootable = [path for path in boot.iterdir() if path.name.startswith('initrd.img-')
                    and 'aegis-refused' not in path.name]
        case.assertFalse({path.read_bytes() for path in bootable} & quarantined)
        copies = {path.read_bytes() for path in backup.iterdir() if '.refused-' in path.name}
        copies |= {path.read_bytes() for path in boot.glob('initrd.img-*.aegis-refused*')
                   if path.is_file()}
        case.assertLessEqual(quarantined, copies)

    class Cut(BaseException):
        pass

    real_rename, real_unlink, real_digest = os.rename, Path.unlink, hashlib.file_digest

    def cut_rename(source, target, **kwargs):
        if '.refused-' in str(target) and str(target).startswith(str(backup)):
            raise Cut
        return real_rename(source, target, **kwargs)

    def cut_unlink(path, *args, **kwargs):
        if path.parent == boot and 'aegis-refused' in path.name:
            raise Cut
        return real_unlink(path, *args, **kwargs)

    def torn(source, digest):
        if source.writable():
            return hashlib.sha256(b'torn copy')
        return real_digest(source, digest)

    cuts = [mock.patch.object(policy, 'retain_refused', side_effect=Cut),
            mock.patch.object(hashlib, 'file_digest', side_effect=torn),
            mock.patch.object(os, 'rename', side_effect=cut_rename),
            mock.patch.object(Path, 'unlink', autospec=True, side_effect=cut_unlink)]
    with separate_boot(boot), contextlib.redirect_stdout(io.StringIO()):
        for cut in cuts:
            with cut, case.assertRaises((Cut, ValueError)):
                uninstall()
            whole()
            if cut is cuts[1]:
                case.assertEqual(list(backup.glob('*.incomplete')), [])
        # A killed copy leaves a torn private file; the next pass replaces it.
        (backup / ('initrd.img-' + kernel + '.aegis-refused.incomplete')).write_bytes(b'quaran')
        uninstall()
    assert_retained(case, boot, backup, kernel, rows)


def legacy_owner_reserves_before_the_build(case, module, host, boot, build_module, kind):
    """An owner of an earlier release reserved nothing: upgrade and resumed apply (review 360)."""
    policy = sys.modules['aegis_initrd_policy']
    names = []

    def refused(kernel, *, nonce):
        names.append(boot / ('.aegis-%s-%s-%s' % (kind, kernel, host.manifest()['inverse_token'])))
        names[-1].write_bytes(b'refused candidate')
        raise ValueError('builder refused')

    with mock.patch.object(build_module, 'build_candidate', side_effect=refused):
        for attempt in range(3):
            if attempt == 1:
                names.pop().unlink()
                manifest = host.manifest()
                case.assertRegex(manifest.pop('inverse_token'), '^[0-9a-f]{16}$')
                policy.save_manifest(manifest)
            with case.assertRaisesRegex(ValueError, 'builder refused'):
                module.apply(opt_in=True)
    case.assertEqual(len(names), 2)
    case.assertEqual(len(set(names)), 1)
    with contextlib.redirect_stdout(io.StringIO()):
        module.rollback()
    case.assertEqual(list(boot.glob('.aegis-*')), [])
    case.assertEqual(host.manifest()['phase'], 'rolled_back')


def killed_write_never_blocks_the_removal(case, module, root, backup):
    """SIGKILL inside each staged policy write of one apply (25 Nov, 24.04 guest).

    The temporary kept the helper directory or the dracut gate from being removed:
    every later uninstall and package purge refused for good.
    """
    policy = sys.modules['aegis_initrd_policy']
    real, removed = os.replace, 0

    def write(path, raw, mode):
        path = policy.Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        policy.write_exact_file(path, raw, mode)

    patch = mock.patch.object(policy, 'atomic', side_effect=write)
    patch.start()
    case.addCleanup(patch.stop)
    for target in range(1, 200):
        child = os.fork()
        if child == 0:
            seen = [0]

            def killed(source, destination, **kwargs):
                seen[0] += os.path.basename(os.fspath(source)).startswith('.aegis-tmp-')
                if seen[0] == target:
                    os._exit(9)
                return real(source, destination, **kwargs)

            try:
                with mock.patch.object(os, 'replace', side_effect=killed), \
                     contextlib.redirect_stdout(io.StringIO()):
                    module.apply(opt_in=True)
                os._exit(0)
            finally:
                os._exit(3)
        status = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
        case.assertIn(status, (0, 9), target)
        torn = list(root.rglob('.aegis-tmp-*'))
        case.assertEqual(len(torn), 1 if status else 0)
        with contextlib.redirect_stdout(io.StringIO()):
            module.uninstall()
        # A kill before the first owner manifest owns nothing to remove yet.
        case.assertEqual([path for path in root.rglob('.aegis-tmp-*') if path.parent != backup], [])
        removed += bool(torn) and torn[0].parent != backup
        if status == 0:
            break
    case.assertEqual(status, 0)
    case.assertGreater(removed, 4)


def _refused(case, call, message):
    from aegis_auto_foreign_policy import ForeignPolicyRefused
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        with case.assertRaises(ForeignPolicyRefused) as caught:
            call()
    case.assertEqual(out.getvalue(), '')
    case.assertIs(type(caught.exception), ForeignPolicyRefused)
    case.assertEqual(str(caught.exception), message)
    return caught.exception


class RemovalAfterKilledManifestWrite(unittest.TestCase):
    def test_staged_first_manifest_alone_owns_nothing(self):
        """26.04 guest, 25 Nov: it alone refused every package removal for good."""
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
        import aegis_initrd_policy as policy
        import test_split_deb_upgrade_hooks as hooks
        fx = hooks.BootPolicyPurge('test_ordinary_boot_files_are_not_evidence')
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        backup = hooks.BOOT_BACKUP
        staged = backup + '/' + policy.staging_path(Path('/' + backup + '/manifest.json')).name
        fx.without_manifest(policy_files=False, copies=False)
        fx.put(staged, b'{', 0o600)
        for extra in (backup + '/.aegis-tmp-' + '0' * 32, backup + '/7.0.0-38-generic.initrd',
                      'boot/.aegis-candidate-7.0.0-38-generic-0011223344556677'):
            with self.subTest(extra=extra):
                fx.put(extra, b'x', 0o600)
                with self.assertRaisesRegex(ValueError, 'without its owner manifest'):
                    fx.hook()['postrm_cleanup']('purge')
                self.assertTrue((fx.root / staged).is_file())
                (fx.root / extra).unlink()
        hook = fx.hook()
        hook['source_bytes'] = mock.Mock(side_effect=AssertionError('must not read helpers'))
        hook['retain_boot_policy_helper']()
        fx.hook()['postrm_cleanup']('purge')
        self.assertEqual(fx.uninstall_calls(), [])
        self.assertFalse(os.path.lexists(fx.root / backup))


@unittest.skipUnless(os.geteuid() == 0, 'transaction fixtures require root-owned files')
class DracutUnfinishedApply(unittest.TestCase):
    def setUp(self):
        import public_initrd_fixtures as fixtures
        self.p = fixtures.p
        self.fx = fixtures.Transactions(
            'test_apply_requires_reboot_and_preserves_private_originals')
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)

    def test_killed_write_never_blocks_the_removal(self):
        killed_write_never_blocks_the_removal(self, self.p, self.fx.root, self.fx.paths['BACKUP'])

    def test_owner_without_a_reservation_reserves_before_the_build(self):
        legacy_owner_reserves_before_the_build(self, self.p, self.fx, self.fx.boot, self.p, 'candidate')

    def test_quarantined_image_on_a_separate_boot_filesystem_is_retained(self):
        self.p.apply(opt_in=True)
        quarantined_image_is_retained(self, self.fx.boot, self.fx.paths['BACKUP'],
                                      self.fx.kernels[0], self.p.uninstall)
        self.assertEqual(self.fx.manifest()['phase'], 'removed')

    def test_second_quarantine_on_a_separate_boot_filesystem_still_denies_the_image(self):
        self.p.apply(opt_in=True)
        kernel, good = self.fx.kernels
        image = self.fx.boot / ('initrd.img-' + kernel)
        (self.fx.boot / 'grub').mkdir(exist_ok=True)
        (self.fx.boot / 'grub/grubenv').write_bytes(b'environment')
        grub = ("submenu 'advanced' 'gnulinux-advanced-fixture' {\n"
                "menuentry 'verified' 'gnulinux-" + good + "-advanced-fixture' { }\n}\n")
        def denied(pattern):
            self.assertFalse(image.exists(), 'a copy ran before the image was denied')
            return retain(pattern)

        retain, stash = self.p.retain_refused, lambda: sorted(
            path.read_bytes() for path in self.fx.boot.glob(image.name + '.aegis-refused-*'))
        for raw, failing in ((b'first', False), (b'second', False), (b'third', True), (b'fourth', False)):
            image.write_bytes(raw)
            with separate_boot(self.fx.boot), \
                 mock.patch.object(self.p, 'retain_refused',
                                   side_effect=OSError(28, 'full') if failing else denied), \
                 mock.patch.object(self.p, 'verify_profile', side_effect=ValueError('unreviewed')), \
                 mock.patch.object(self.p, 'read_config', return_value=grub):
                self.p.kernel_hook(kernel)
            self.assertFalse(image.exists())
            self.assertEqual(Path(str(image) + '.aegis-refused').read_bytes(), raw)
            self.assertEqual(stash(), [b'second'] if failing else [])
        kept = sorted(path.read_bytes() for path in self.fx.paths['BACKUP'].glob(kernel + '.refused-*'))
        self.assertEqual(kept, [b'first', b'second', b'third'])

    def test_failed_stash_never_keeps_the_unverified_image_bootable(self):
        self.p.apply(opt_in=True)
        kernel, good = self.fx.kernels
        image = self.fx.boot / ('initrd.img-' + kernel)
        (self.fx.boot / 'grub').mkdir(exist_ok=True)
        (self.fx.boot / 'grub/grubenv').write_bytes(b'environment')
        grub = ("submenu 'advanced' 'gnulinux-advanced-fixture' {\n"
                "menuentry 'verified' 'gnulinux-" + good + "-advanced-fixture' { }\n}\n")
        Path(str(image) + '.aegis-refused').write_bytes(b'earlier')
        image.write_bytes(b'unverified')
        real = os.replace

        def failing(source, target, **kwargs):
            if '.aegis-refused-' in str(target):
                raise OSError(errno.EIO, 'stash')
            return real(source, target, **kwargs)

        with mock.patch.object(os, 'replace', side_effect=failing), \
             mock.patch.object(self.p, 'verify_profile', side_effect=ValueError('unreviewed')), \
             mock.patch.object(self.p, 'read_config', return_value=grub):
            self.p.kernel_hook(kernel)
        self.assertFalse(image.exists())
        self.assertEqual(Path(str(image) + '.aegis-refused').read_bytes(), b'unverified')

    def test_interrupted_retention_resumes(self):
        self.p.apply(opt_in=True)
        interrupted_retention_resumes(self, self.p, self.fx.boot, self.fx.paths['BACKUP'],
                                      self.fx.kernels[0], self.p.uninstall)
        self.assertEqual(self.fx.manifest()['phase'], 'removed')

    def _partway(self):
        real, seen = self.p.regenerated_or_original, [0]

        def flaky(kernel, manifest):
            seen[0] += 1
            if seen[0] == 2:
                raise ValueError('second kernel refused')
            return real(kernel, manifest)

        with mock.patch.object(self.p, 'regenerated_or_original', side_effect=flaky):
            with self.assertRaises(ValueError):
                self.p.uninstall()
        self.assertEqual(self.fx.manifest()['phase'], 'uninstalling')
        self.assertTrue(all(not path.exists() and not path.is_symlink()
                            for path in self.p.policy_files()))

    def _reboot(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.p.apply(opt_in=True)
        self.assertEqual(json.loads(out.getvalue())['status'], 'reboot_required')
        self.assertEqual(self.fx.manifest()['phase'], 'awaiting_reboot')

    def test_partway_uninstall_apply_is_typed_resume_refusal(self):
        self.p.apply(opt_in=True)
        self._partway()
        before = _freeze(self.fx.root)
        _refused(self, lambda: self.p.apply(opt_in=True),
                 'unfinished uninstall requires resume')
        self.assertEqual(before, _freeze(self.fx.root))
        self.assertEqual(self.fx.manifest()['phase'], 'uninstalling')

    def test_uninstalling_with_files_present_refuses_without_rewrite(self):
        self.p.apply(opt_in=True)
        manifest = self.fx.manifest()
        manifest['phase'] = 'uninstalling'
        self.p.save_manifest(manifest)
        before = _freeze(self.fx.root)
        _refused(self, lambda: self.p.apply(opt_in=True),
                 'unfinished uninstall requires resume')
        self.assertEqual(before, _freeze(self.fx.root))

    def test_rollback_then_apply_reboots(self):
        self.p.apply(opt_in=True)
        self.p.rollback()
        self.assertEqual(self.fx.manifest()['phase'], 'rolled_back')
        self._reboot()

    def test_partway_uninstall_rollback_then_apply_reboots(self):
        self.p.apply(opt_in=True)
        self._partway()
        self.p.rollback()
        self.assertEqual(self.fx.manifest()['phase'], 'rolled_back')
        self._reboot()

    def _plant_foreign_policy(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.p.apply(opt_in=True)
        manifest = self.fx.manifest()
        manifest['phase'] = 'uninstalling'
        self.p.save_manifest(manifest)
        self.assertTrue(self.p.DROPIN.is_file())
        self.p.DROPIN.write_bytes(b'foreign initrd policy')

    def test_foreign_file_during_uninstall_refuses_without_write(self):
        # apply names the phase before verify_ownership. rollback, uninstall,
        # kernel-preflight and kernel-hook still call verify_ownership in this
        # phase, so a present foreign file is an ownership refusal and no write.
        # Each entry starts from a new transaction: one call must not decide
        # the next.
        messages = {
            'apply': 'unfinished uninstall requires resume',
            'rollback': 'initrd policy ownership mismatch',
            'uninstall': 'initrd policy ownership mismatch',
            'kernel-preflight': 'initrd policy ownership mismatch',
            'kernel-hook': 'initrd policy ownership mismatch',
        }
        with mock.patch.object(self.p, 'quarantine',
                                side_effect=AssertionError('quarantine must not run')):
            for name, message in messages.items():
                with self.subTest(entry=name):
                    self.doCleanups()
                    self.setUp()
                    self._plant_foreign_policy()
                    kernel = self.fx.kernels[0]
                    call = {
                        'apply': lambda: self.p.apply(opt_in=True),
                        'rollback': self.p.rollback,
                        'uninstall': self.p.uninstall,
                        'kernel-preflight': lambda: self.p.kernel_preflight(kernel),
                        'kernel-hook': lambda: self.p.kernel_hook(kernel),
                    }[name]
                    before = _freeze(self.fx.root)
                    try:
                        _refused(self, call, message)
                    finally:
                        self.assertEqual(before, _freeze(self.fx.root))
                        self.assertEqual(self.p.DROPIN.read_bytes(), b'foreign initrd policy')
                        self.assertEqual(self.fx.manifest()['phase'], 'uninstalling')


@unittest.skipUnless(os.geteuid() == 0, 'transaction fixtures require root-owned files')
class ClassicUnfinishedApply(unittest.TestCase):
    def setUp(self):
        import public_initrd_fixtures as fixtures
        self.host = fixtures.ClassicTransactions()
        self.host.setUp()
        self.addCleanup(self.host.doCleanups)

    def test_owner_without_a_reservation_reserves_before_the_build(self):
        legacy_owner_reserves_before_the_build(self, self.host.c, self.host.tx, self.host.tx.boot,
                                               self.host.c, 'classic-candidate')

    def _normal(self):
        def normal(kernel, **_):
            path = self.host.tx.boot / ('.normal-' + kernel)
            path.write_bytes(self.host.originals[kernel])
            return path

        return mock.patch.object(self.host.c, 'build_normal', side_effect=normal)

    def test_killed_write_never_blocks_the_removal(self):
        tx = self.host.tx
        with self._normal():
            killed_write_never_blocks_the_removal(self, self.host.c, tx.root, tx.paths['BACKUP'])

    def _separate_boot(self, check, *before):
        classic, tx = self.host.c, self.host.tx
        classic.apply(opt_in=True)
        with self._normal():
            check(self, *before, tx.boot, tx.paths['BACKUP'], tx.kernels[0], classic.uninstall)
        self.assertEqual(tx.manifest()['phase'], 'removed')

    def test_quarantined_image_on_a_separate_boot_filesystem_is_retained(self):
        self._separate_boot(quarantined_image_is_retained)

    def test_interrupted_retention_resumes(self):
        self._separate_boot(interrupted_retention_resumes, self.host.c.policy)

    def _partway(self):
        classic, tx = self.host.c, self.host.tx
        seen = [0]

        def normal(kernel, **kwargs):
            seen[0] += 1
            if seen[0] == 2:
                raise ValueError('second kernel refused')
            path = tx.boot / ('.normal-' + str(seen[0]))
            path.write_bytes(self.host.originals[kernel])
            return path

        with mock.patch.object(classic, 'build_normal', side_effect=normal):
            with self.assertRaises(ValueError):
                classic.uninstall()
        self.assertEqual(tx.manifest()['phase'], 'uninstalling')
        self.assertTrue(all(not path.exists() and not path.is_symlink()
                            for path in classic.owned_policy_files()))

    def test_partway_uninstall_apply_is_typed_inverse_refusal(self):
        classic, tx = self.host.c, self.host.tx
        classic.apply(opt_in=True)
        self._partway()
        before = _freeze(tx.root)
        _refused(self, lambda: classic.apply(opt_in=True),
                 'classic inverse must finish before another apply')
        self.assertEqual(before, _freeze(tx.root))
        self.assertEqual(tx.manifest()['phase'], 'uninstalling')

    def test_uninstalling_with_files_present_refuses_without_rewrite(self):
        classic, tx = self.host.c, self.host.tx
        classic.apply(opt_in=True)
        manifest = tx.manifest()
        manifest['phase'] = 'uninstalling'
        import public_initrd_fixtures as fixtures
        fixtures.p.save_manifest(manifest)
        before = _freeze(tx.root)
        _refused(self, lambda: classic.apply(opt_in=True),
                 'classic inverse must finish before another apply')
        self.assertEqual(before, _freeze(tx.root))

    def test_partway_uninstall_rollback_then_apply_reboots(self):
        # Outcome of the accepted classic recovery test
        # test_partial_uninstall_can_rollback_and_reapply_without_admitting_this_boot:
        # rollback from uninstalling restores every original and reports
        # rolled_back, then apply is a new opt-in. That is the same exit as dracut.
        classic, tx = self.host.c, self.host.tx
        classic.apply(opt_in=True)
        old = tx.manifest()
        self._partway()
        result = classic.rollback()
        self.assertEqual(result['status'], 'rolled_back')
        self.assertEqual(tx.manifest()['phase'], 'rolled_back')
        for kernel, raw in self.host.originals.items():
            self.assertEqual((tx.boot / ('initrd.img-' + kernel)).read_bytes(), raw)
            self.assertEqual(Path(old['backups'][kernel]['path']).read_bytes(), raw)
        again = classic.apply(opt_in=True)
        self.assertEqual(again['status'], 'reboot_required')
        current = tx.manifest()
        self.assertEqual(current['phase'], 'awaiting_reboot')
        import public_initrd_fixtures as fixtures
        fixtures.p.verify_ownership(current)
        for kernel, record in current['images'].items():
            self.assertNotEqual(record['nonce'], old['images'][kernel]['nonce'])
            self.assertEqual(Path(current['backups'][kernel]['path']).read_bytes(),
                             self.host.originals[kernel])
        kernel = tx.kernels[0]
        record = current['images'][kernel]
        with self.assertRaisesRegex(ValueError, 'requires a new boot'):
            fixtures.p.verify_boot_identity(
                kernel, record['sha256'], record['nonce'],
                profile=fixtures.p.owner_profile(current))

    def test_rollback_then_apply_reboots(self):
        classic, tx = self.host.c, self.host.tx
        classic.apply(opt_in=True)
        classic.rollback()
        self.assertEqual(tx.manifest()['phase'], 'rolled_back')
        result = classic.apply(opt_in=True)
        self.assertEqual(result['status'], 'reboot_required')
        self.assertEqual(tx.manifest()['phase'], 'awaiting_reboot')

    def _plant_foreign_policy(self):
        classic, tx = self.host.c, self.host.tx
        classic.apply(opt_in=True)
        manifest = tx.manifest()
        manifest['phase'] = 'uninstalling'
        import public_initrd_fixtures as fixtures
        fixtures.p.save_manifest(manifest)
        hook = classic.BUILD_HOOK
        self.assertTrue(hook.is_file())
        hook.write_bytes(b'foreign classic policy')
        return hook

    def test_foreign_file_during_uninstall_refuses_without_write(self):
        # apply names the phase before verify_ownership. rollback, uninstall
        # and kernel-hook still call it while uninstalling. kernel-preflight
        # refuses the phase before that call. Each entry starts from a new
        # transaction.
        import public_initrd_fixtures as fixtures
        messages = {
            'apply': 'classic inverse must finish before another apply',
            'rollback': 'initrd policy ownership mismatch',
            'uninstall': 'initrd policy ownership mismatch',
            'kernel-preflight': 'classic transaction is not ready for kernel updates',
            'kernel-hook': 'initrd policy ownership mismatch',
        }
        with mock.patch.object(fixtures.p, 'quarantine',
                                side_effect=AssertionError('quarantine must not run')):
            for name, message in messages.items():
                with self.subTest(entry=name):
                    self.doCleanups()
                    self.setUp()
                    hook = self._plant_foreign_policy()
                    classic, tx = self.host.c, self.host.tx
                    kernel = tx.kernels[0]
                    call = {
                        'apply': lambda: classic.apply(opt_in=True),
                        'rollback': classic.rollback,
                        'uninstall': classic.uninstall,
                        'kernel-preflight': lambda: classic.kernel_preflight(kernel),
                        'kernel-hook': lambda: classic.kernel_hook(kernel),
                    }[name]
                    before = _freeze(tx.root)
                    try:
                        _refused(self, call, message)
                    finally:
                        self.assertEqual(before, _freeze(tx.root))
                        self.assertEqual(hook.read_bytes(), b'foreign classic policy')
                        self.assertEqual(tx.manifest()['phase'], 'uninstalling')


def _show_root_ids():
    """Show uid 0 the way the rest of this suite does. Modes stay real."""
    real = {name: getattr(os, name) for name in ('stat', 'lstat', 'fstat')}
    sequence = {
        'st_mode', 'st_ino', 'st_dev', 'st_nlink', 'st_uid', 'st_gid', 'st_size',
        'st_atime', 'st_mtime', 'st_ctime'}

    def rootish(result):
        values = list(result)
        values[4] = 0
        values[5] = 0
        extra = {name: getattr(result, name) for name in dir(result)
                 if name.startswith('st_') and name not in sequence}
        return os.stat_result(values, extra)

    for name, function in real.items():
        setattr(os, name, (lambda function: lambda *args, **kwargs: rootish(function(*args, **kwargs)))(function))
    os.geteuid = lambda: 0
    os.getegid = lambda: 0


def _modes_allow_transaction(path):
    for item in (path, *path.parents):
        meta = item.lstat()
        if item.is_symlink() or not stat.S_ISDIR(meta.st_mode) or meta.st_mode & 0o022:
            return False
    return True


def _trusted_work_directory():
    bases = []
    root_home = Path('/root')
    if root_home.is_dir() and os.access(root_home, os.W_OK):
        bases.append(root_home)
    bases.append(Path.home())
    for base in bases:
        if _modes_allow_transaction(base):
            path = Path(tempfile.mkdtemp(prefix='initrd-main-', dir=base))
            path.chmod(0o700)
            return path
    raise RuntimeError('no directory whose ancestors pass the transaction mode check')


def _main_guard_source():
    import aegis_initrd_policy as policy
    text = Path(policy.__file__).read_text(encoding='utf-8')
    marker = "if __name__ == '__main__':\n"
    return policy, text[text.rindex(marker):]


def _command_child(kind):
    """Run the policy module's real __main__ guard inside the fixture."""
    os.umask(0o022)
    work = Path(os.environ['AEGIS_INITRD_MAIN_WORK'])
    os.environ['TMPDIR'] = str(work)
    tempfile.tempdir = str(work)
    _show_root_ids()
    if kind == 'dracut':
        case = DracutUnfinishedApply('test_partway_uninstall_apply_is_typed_resume_refusal')
        case.setUp()
        case.fx.tmp._finalizer.detach()
        with contextlib.redirect_stdout(io.StringIO()):
            case.p.apply(opt_in=True)
        manifest = case.fx.manifest()
        manifest['phase'] = 'uninstalling'
        case.p.save_manifest(manifest)
        root = case.fx.root
        phrase = 'unfinished uninstall requires resume'
    elif kind == 'classic':
        case = ClassicUnfinishedApply('test_partway_uninstall_apply_is_typed_inverse_refusal')
        case.setUp()
        case.host.tx.tmp._finalizer.detach()
        case.host.c.apply(opt_in=True)
        manifest = case.host.tx.manifest()
        manifest['phase'] = 'uninstalling'
        import public_initrd_fixtures as fixtures
        fixtures.p.save_manifest(manifest)
        root = case.host.tx.root
        phrase = 'classic inverse must finish before another apply'
    else:
        raise SystemExit('unknown command child')
    before = _command_freeze(root)
    policy, guard = _main_guard_source()
    sys.argv = ['aegis_initrd_policy.py', 'apply', '--opt-in']
    namespace = dict(policy.__dict__)
    namespace['__name__'] = '__main__'
    try:
        exec(compile(guard, policy.__file__, 'exec'), namespace)
    except SystemExit as error:
        code = error.code
        Path(os.environ['AEGIS_INITRD_MAIN_STAMP']).write_text(json.dumps({
            'changed': _command_freeze(root) != before,
            'code': code if isinstance(code, int) else None,
            'code_text': code if isinstance(code, str) else None,
            'phrase': phrase,
        }), encoding='utf-8')
        raise
    Path(os.environ['AEGIS_INITRD_MAIN_STAMP']).write_text(json.dumps({
        'changed': _command_freeze(root) != before,
        'code': None,
        'code_text': None,
        'phrase': phrase,
        'returned': True,
    }), encoding='utf-8')
    raise SystemExit('main guard returned')


class UnfinishedApplyCommand(unittest.TestCase):
    """main() must exit non-zero on an unfinished uninstall.

    The child shows uid 0 and keeps real directory modes, same as the suite's
    other substituted-uid runs. The fixture sits where every ancestor is a
    real directory without group or other write, so the transaction-ancestor
    check still runs. /tmp is not used: it fails that check.
    """

    def _run(self, kind, phrase):
        work = _trusted_work_directory()
        stamp = work / 'result.json'
        env = os.environ.copy()
        env['AEGIS_INITRD_MAIN_CHILD'] = kind
        env['AEGIS_INITRD_MAIN_WORK'] = str(work)
        env['AEGIS_INITRD_MAIN_STAMP'] = str(stamp)
        env['PYTHONDONTWRITEBYTECODE'] = '1'
        try:
            proc = subprocess.run(
                [sys.executable, '-I', '-B', str(Path(__file__).resolve())],
                env=env, cwd=str(Path(__file__).resolve().parents[2]),
                capture_output=True, text=True, timeout=60, check=False)
            self.assertTrue(stamp.is_file(), proc.stderr[-2000:])
            recorded = json.loads(stamp.read_text(encoding='utf-8'))
            self.assertFalse(recorded.get('returned', False), proc.stderr[-2000:])
            self.assertNotEqual(proc.returncode, 0, proc.stderr[-2000:])
            self.assertIn('AEGIS initrd policy refused:', proc.stderr)
            self.assertIn(phrase, proc.stderr)
            self.assertEqual(proc.stdout, '')
            self.assertFalse(recorded['changed'])
            self.assertIn(phrase, recorded['code_text'] or '')
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_dracut_main_unfinished_uninstall_exits_nonzero(self):
        self._run('dracut', 'unfinished uninstall requires resume')

    def test_classic_main_unfinished_uninstall_exits_nonzero(self):
        self._run('classic', 'classic inverse must finish before another apply')


if __name__ == '__main__':
    if os.environ.get('AEGIS_INITRD_MAIN_CHILD'):
        _command_child(os.environ['AEGIS_INITRD_MAIN_CHILD'])
    else:
        unittest.main()
