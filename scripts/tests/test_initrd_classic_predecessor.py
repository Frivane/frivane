#!/usr/bin/env python3
"""Nonbooted journal models; synthetic root metadata is NOT Linux admission."""
import copy
import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import public_initrd_fixtures as fixtures

p = fixtures.p
REAL_VERIFY_PROFILE = p.verify_profile
import aegis_initrd_classic as c
REAL_VERIFY_BUILD_SOURCES = c.verify_build_sources

# Independently recorded git-show source digests, not the implementation roster.
# 1184e2c4 (composite-6) and 96844870 (slowhw), both support amd64 and arm64.
def install_previous_generation(case, pair, hook=None):
    """Replace a current apply with one frozen package-path generation.

    Current hooks call the policy-owned helper. The historical owner called
    the client package helper and did not own those copies.
    """
    owner = case.tx.manifest()
    profile = p.owner_profile(owner)
    selected = None
    for files in p.previous_policy_files(profile=profile):
        stamp = json.loads(files[c.SOURCE_STAMP])
        if (stamp['policy_sha256'], stamp['classic_sha256']) != pair:
            continue
        if hook is not None and files[c.BUILD_HOOK] != hook:
            continue
        selected = files
        break
    case.assertIsNotNone(selected)
    for path in p.policy_files(profile=profile):
        if path not in selected and (path.exists() or path.is_symlink()):
            path.unlink()
    for path, raw in selected.items():
        mode = 0o600 if path == c.SOURCE_STAMP else 0o755 if path in (c.BUILD_HOOK, p.HOOK, p.PREHOOK) else 0o644
        p.atomic(path, raw, mode)
    owner['owned'] = {str(path): hashlib.sha256(raw).hexdigest() for path, raw in selected.items()}
    owner['phase'] = 'active'
    owner['applied_boot_id'] = 'previous-boot'
    p.save_manifest(owner)
    return owner


REG = fixtures.REG
cpio = fixtures.cpio


PREVIOUS = (
    ('6f8aae2ad056ab8e6e426eb458fe500b204e4aac26ca6f81869ce9a1dcd96c37',
     '0a6ded70fff93beae4c0ffce9598a0a5a5b138daf746f33a1a1154f889c82a36'),
    ('20b4ca3033af0a51bd00278e45f80de91497542b71e3621be497695548e575f1',
     '0a6ded70fff93beae4c0ffce9598a0a5a5b138daf746f33a1a1154f889c82a36'))


class ClassicPredecessor(unittest.TestCase):
    def setUp(self):
        fixtures.ClassicTransactions.setUp(self)
        # Only this inert model has a synthetic root view. Preserve real modes,
        # hashes, link counts, sizes and race identities; no privilege escalation.
        real_lstat, real_stat, real_fstat = Path.lstat, Path.stat, os.fstat
        def root_meta(meta):
            fields = {key: getattr(meta, key) for key in dir(meta) if key.startswith('st_')}
            fields.update(st_uid=0, st_gid=0)
            return SimpleNamespace(**fields)
        def view(method, path, *args, **kwargs):
            meta = method(path, *args, **kwargs)
            return root_meta(meta) if path.is_relative_to(self.tx.root) else meta
        self.stack.enter_context(mock.patch.object(Path, 'lstat', lambda path, *a, **kw: view(real_lstat, path, *a, **kw)))
        self.stack.enter_context(mock.patch.object(Path, 'stat', lambda path, *a, **kw: view(real_stat, path, *a, **kw)))
        self.stack.enter_context(mock.patch.object(os, 'fstat', lambda fd: root_meta(real_fstat(fd))))
        self.stack.enter_context(mock.patch.object(os, 'geteuid', return_value=0))
        self.profile = self.stack.enter_context(mock.patch.object(p, 'classic_host_profile', return_value=p.CLASSIC_PROFILE_AMD64))
        # ahci is a finite local role in both profiles; virtio_blk is builtin
        # (not an admitted module) in the reviewed amd64 kernel.
        for kernel in self.tx.kernels:
            prefix = 'usr/lib/modules/' + kernel + '/kernel/'
            raw = fixtures.cpio([(prefix + 'drivers/ata/ahci.ko', b'nonbooted storage canary', fixtures.REG),
                (prefix + 'drivers/net/virtio_net.ko', b'nonbooted network canary', fixtures.REG)])
            (self.tx.boot / ('initrd.img-' + kernel)).write_bytes(raw)
            self.originals[kernel] = raw
        def build(kernel, *, nonce):
            self.tx.counter += 1
            path = self.tx.boot / ('.classic-candidate-' + str(self.tx.counter))
            path.write_bytes(fixtures.cpio([('usr/lib/modules/' + kernel + '/kernel/drivers/ata/ahci.ko',
                b'nonbooted storage canary', fixtures.REG), ('etc/aegis-initrd-id', nonce.encode() + b'\n', fixtures.REG)]))
            return path
        self.build.side_effect = build

    def previous_owner(self, pair=PREVIOUS[0], *, hook=None):
        self.c.apply(opt_in=True)
        return install_previous_generation(self, pair, hook=hook)

    def normal(self, kernel):
        self.tx.counter += 1
        path = self.tx.boot / ('.normal-' + str(self.tx.counter))
        path.write_bytes(self.originals[kernel])
        return path

    def test_previous_apply_rebuilds_restamps_preserves_originals_and_requires_new_boot(self):
        old = self.previous_owner()
        count = self.tx.counter
        self.c.apply(opt_in=True)
        new = self.tx.manifest()
        self.assertEqual(self.tx.counter - count, len(self.tx.kernels))
        self.assertEqual(new['owned'], p.policy_hashes(c.owned_policy_files()))
        self.assertEqual(new['phase'], 'awaiting_reboot')
        self.assertEqual(new['applied_boot_id'], 'boot-a')
        self.assertNotIn('policy_upgrade', new)
        self.assertEqual(new['backups'], old['backups'])
        for kernel, raw in self.originals.items():
            self.assertEqual(Path(new['backups'][kernel]['path']).read_bytes(), raw)
            self.assertNotEqual(new['images'][kernel]['nonce'], old['images'][kernel]['nonce'])
        p.verify_ownership(new)

    def test_previous_remove_and_purge_typed_uninstall_regenerates_ordinary_images(self):
        self.previous_owner()
        with mock.patch.object(c, 'build_normal', side_effect=self.normal):
            self.c.uninstall()
            self.c.uninstall()  # retry before package purge erases private history
        self.assertEqual(self.tx.manifest()['phase'], 'removed')
        self.assertTrue(all(not path.exists() for path in c.owned_policy_files()))
        for kernel, raw in self.originals.items():
            self.assertEqual((self.tx.boot / ('initrd.img-' + kernel)).read_bytes(), raw)

    def test_previous_rollback_and_reapply_archives_history(self):
        self.previous_owner()
        self.c.rollback()
        self.c.apply(opt_in=True)
        self.assertEqual(self.tx.manifest()['phase'], 'awaiting_reboot')
        self.assertEqual(len(list(p.BACKUP.parent.glob(p.BACKUP.name + '-classic-*'))), 1)

    def test_package_remove_then_purge_delegates_to_the_real_classic_inverse(self):
        self.check_package_remove_then_purge(has_systemd=False)

    def test_package_remove_then_purge_with_systemd_delegates_to_the_real_classic_inverse(self):
        self.check_package_remove_then_purge(has_systemd=True)

    def check_package_remove_then_purge(self, *, has_systemd):
        # Exercise the actual generated postrm dispatch as well as the real
        # ownership/inverse below. Filesystem purge has its independent suite;
        # this nonbooted test replaces only package preflight/erase operations
        # and the subprocess boundary (never the ownership decision).
        import test_split_deb_upgrade_hooks as package
        self.previous_owner()
        hook = package.generated_postrm(self.tx.root)
        # Only the generated hook gets this filesystem view. Never probe the
        # host's systemd tools or hide files from the real classic inverse.
        def hook_path(path):
            if str(path) in ('/usr/bin/systemctl', '/usr/bin/systemd-tmpfiles'):
                return SimpleNamespace(is_file=lambda: has_systemd)
            return Path(path)
        hook['Path'] = hook_path
        plan = {'owner': True}
        hook['preflight_boot_policy'] = lambda: plan
        hook['_retained_boot_helper_ok'] = lambda: True
        hook['boot_policy_owner'] = lambda: False
        calls = []
        inverse = ['/usr/bin/python3', '-I', '-B',
            str(self.tx.root / hook['BOOT_BACKUP'] / hook['BOOT_HELPER'] / 'aegis_initrd_policy.py'), 'uninstall']
        reload = ['/usr/bin/systemctl', 'daemon-reload']
        tmpfiles = ['/usr/bin/systemd-tmpfiles', '--remove', '/usr/lib/tmpfiles.d/aegis-client.conf']
        def run(argv, **kwargs):
            # Reload may be before/after inverse; it is not another uninstall.
            # No unexpected command is silently accepted or actually executed.
            self.assertIn(argv, [inverse, reload, tmpfiles] if has_systemd else [inverse])
            calls.append(list(argv))
            if argv == inverse:
                c.uninstall()
            return subprocess.CompletedProcess(argv, 0, b'', b'')
        hook['subprocess'] = SimpleNamespace(run=run, DEVNULL=subprocess.DEVNULL, PIPE=subprocess.PIPE)
        with mock.patch.object(c, 'build_normal', side_effect=self.normal):
            hook['postrm_cleanup']('remove')
        self.assertEqual(self.tx.manifest()['phase'], 'removed')
        self.assertEqual(calls.count(inverse), 1)
        self.assertEqual(calls.count(reload), int(has_systemd))
        self.assertEqual(calls.count(tmpfiles), 0)
        # postrm purge after remove must not execute another inverse; it only
        # erases history, after the real inverse reached its durable end.
        plan['owner'] = False
        hook['preflight_purge'] = lambda: (None, None, None, None, None, plan)
        for name in ('purge_client_installation', 'erase_device_identity', 'purge_completed_receipts',
                     'purge_boot_policy', 'purge_gateway_retained', 'remove_created_parents'):
            hook[name] = mock.Mock()
        hook['postrm_cleanup']('purge')
        self.assertEqual(calls.count(inverse), 1)
        self.assertEqual(calls.count(reload), 2 * int(has_systemd))
        self.assertEqual(calls.count(tmpfiles), int(has_systemd))
        hook['purge_boot_policy'].assert_called_once_with(plan)

    def test_previous_never_qualifies_running_boot_or_kernel_callbacks(self):
        old = self.previous_owner()
        with self.assertRaisesRegex(ValueError, 'ownership manifest differs'):
            p.verify_ownership(old)
        with self.assertRaisesRegex(ValueError, 'ownership manifest differs'):
            p.verify_boot_identity(self.tx.kernels[0], old['images'][self.tx.kernels[0]]['sha256'],
                                   old['images'][self.tx.kernels[0]]['nonce'], profile=self.profile.return_value)
        # Even if every current archive-content check succeeds (unchanged
        # payloads, e.g. the dracut-only slowhw edit), real boot qualification
        # must still pass the STRICT source-owner check, not allow_previous.
        kernel = self.tx.kernels[0]
        record = old['images'][kernel]
        proof = dict(initrd_sha256=record['sha256'], build_nonce=record['nonce'])
        with mock.patch.object(c, 'verify_archive', return_value=proof), \
             self.assertRaisesRegex(ValueError, 'ownership manifest differs'):
            REAL_VERIFY_PROFILE(kernel, self.tx.boot / ('initrd.img-' + kernel), boot=True,
                                profile=self.profile.return_value)
        for callback in (c.kernel_preflight, c.kernel_hook):
            with self.assertRaisesRegex(ValueError, 'ownership manifest differs'):
                callback(self.tx.kernels[0])

    def test_unknown_source_refuses_before_mutation(self):
        old = self.previous_owner()
        source = json.loads(c.SOURCE_STAMP.read_bytes())
        source['policy_sha256'] = 'f' * 64
        p.atomic(c.SOURCE_STAMP, (json.dumps(source, sort_keys=True) + '\n').encode(), 0o600)
        old['owned'][str(c.SOURCE_STAMP)] = hashlib.sha256(c.SOURCE_STAMP.read_bytes()).hexdigest()
        p.save_manifest(old)
        images = {k: (self.tx.boot / ('initrd.img-' + k)).read_bytes() for k in self.tx.kernels}
        for operation in (lambda: c.apply(opt_in=True), c.uninstall, c.rollback):
            with self.assertRaisesRegex(ValueError, 'ownership manifest differs'):
                operation()
            self.assertEqual(self.tx.manifest(), old)
            self.assertEqual(images, {k: (self.tx.boot / ('initrd.img-' + k)).read_bytes() for k in self.tx.kernels})

    def test_known_hashes_cannot_be_crossed_or_borrowed_from_arm64(self):
        self.profile.return_value = p.CLASSIC_PROFILE
        old_pair = ('f4fb9d4e7d6e37313ec169f297565c0f9afb85273fbb50e00ff97505c7916463',
                    '7a7ca55bce7be8c7e01edc61f4c3b4d588e0a3a79c7e75ac21fddedc8c3cb9a5')
        old_hook = b'''#!/bin/sh
set -eu
case "${1:-}" in prereqs) exit 0;; esac
exec /usr/bin/python3 -I -B /usr/local/lib/aegis/helpers/lib/aegis_initrd_policy.py classic-build "${DESTDIR:?}" "${version:?}"
'''
        old = self.previous_owner(old_pair, hook=old_hook)
        p.verify_ownership(old, allow_previous=True)
        source = json.loads(c.SOURCE_STAMP.read_bytes())
        source['classic_sha256'] = PREVIOUS[0][1]  # both known, pair never shipped
        p.atomic(c.SOURCE_STAMP, (json.dumps(source, sort_keys=True) + '\n').encode(), 0o600)
        old['owned'][str(c.SOURCE_STAMP)] = hashlib.sha256(c.SOURCE_STAMP.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError, 'ownership manifest differs'):
            p.verify_ownership(old, allow_previous=True)
        source.update(profile=p.CLASSIC_PROFILE_AMD64, classic_sha256=old_pair[1])
        old['boot_profile'] = p.CLASSIC_PROFILE_AMD64
        p.atomic(c.SOURCE_STAMP, (json.dumps(source, sort_keys=True) + '\n').encode(), 0o600)
        old['owned'][str(c.SOURCE_STAMP)] = hashlib.sha256(c.SOURCE_STAMP.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError, 'ownership manifest differs'):
            p.verify_ownership(old, allow_previous=True)

    def test_early_arm64_hook_migrates_and_old_snapshot_is_extended_not_discarded(self):
        self.profile.return_value = p.CLASSIC_PROFILE
        old_pair = ('f4fb9d4e7d6e37313ec169f297565c0f9afb85273fbb50e00ff97505c7916463',
                    '7a7ca55bce7be8c7e01edc61f4c3b4d588e0a3a79c7e75ac21fddedc8c3cb9a5')
        old_hook = b'''#!/bin/sh
set -eu
case "${1:-}" in prereqs) exit 0;; esac
exec /usr/bin/python3 -I -B /usr/local/lib/aegis/helpers/lib/aegis_initrd_policy.py classic-build "${DESTDIR:?}" "${version:?}"
'''
        old = self.previous_owner(old_pair, hook=old_hook)
        for key in ('classic_overlay_inputs', 'classic_builder_sources', 'classic_builder_inputs'):
            old['before'].pop(key)
        p.save_manifest(old)
        # The actual build-source verifier must accept only this owner's hook;
        # candidate production without the explicit migration owner stays strict.
        with mock.patch.object(c, 'classic_tables', return_value={'build': {}, 'factory': {}}), \
             mock.patch.object(c, 'BUILD_SOURCE_TREES', (str(c.BUILD_HOOK.parent),)), \
             mock.patch.object(c, 'BUILD_CORE_SOURCES', ()), \
             mock.patch.object(c, 'classic_gnu_sources', return_value={}), \
             mock.patch.object(c, 'classic_system_sources', return_value={}), \
             mock.patch.object(p, 'command', return_value=b''):
            self.assertEqual(REAL_VERIFY_BUILD_SOURCES(profile=p.CLASSIC_PROFILE, owner=old), {})
            with self.assertRaisesRegex(ValueError, 'owned builder hook changed'):
                REAL_VERIFY_BUILD_SOURCES(profile=p.CLASSIC_PROFILE)
        c.apply(opt_in=True)
        new = self.tx.manifest()
        self.assertEqual(new['last_policy_upgrade']['from_before'], old['before'])
        self.assertTrue(set(old['before']) < set(new['before']))
        self.assertEqual(c.BUILD_HOOK.read_bytes(), c.BUILD_HOOK_BYTES)
        p.verify_ownership(new)

    def test_slowhw_source_pair_also_migrates(self):
        self.previous_owner(PREVIOUS[1])
        c.apply(opt_in=True)
        p.verify_ownership(self.tx.manifest())

    def test_previous_stamp_with_foreign_hook_refuses(self):
        self.previous_owner()
        p.atomic(c.BUILD_HOOK, c.BUILD_HOOK_BYTES + b'# foreign\n', 0o755)
        for operation in (lambda: c.apply(opt_in=True), c.uninstall):
            with self.assertRaisesRegex(ValueError, 'ownership mismatch'):
                operation()

    def test_upgrade_resumes_each_durable_boundary(self):
        old = self.previous_owner()
        atomic, replace, save = p.atomic, p.replace_image, p.save_manifest
        for boundary in ('stamp', 'candidate', 'journal', 'before_rename', 'after_rename'):
            with self.subTest(boundary=boundary):
                # Restore the independent old owner and images for each cut.
                # A finished subtest installs the policy-owned hooks and
                # helpers. The previous generation still calls the package
                # helper, so put those exact bytes back before the next cut.
                install_previous_generation(self, PREVIOUS[0])
                p.save_manifest(copy.deepcopy(old))
                for kernel, record in old['images'].items():
                    candidate = self.build(kernel, nonce=record['nonce'])
                    replace(candidate, self.tx.boot / ('initrd.img-' + kernel), record['sha256'])
                source = dict(schema='aegis_initrd_classic_source_v1', profile=self.profile.return_value,
                              policy_sha256=PREVIOUS[0][0], classic_sha256=PREVIOUS[0][1])
                atomic(c.SOURCE_STAMP, (json.dumps(source, sort_keys=True) + '\n').encode(), 0o600)
                def write(path, raw, mode):
                    atomic(path, raw, mode)
                    if boundary == 'stamp' and path == c.SOURCE_STAMP:
                        raise KeyboardInterrupt('stamp cut')
                def publish(*args):
                    if boundary == 'before_rename':
                        raise KeyboardInterrupt('before rename')
                    replace(*args)
                    if boundary == 'after_rename':
                        raise KeyboardInterrupt('after rename')
                def journal(value):
                    save(value)
                    if boundary == 'journal' and value.get('policy_upgrade') and value['images']:
                        raise KeyboardInterrupt('image journal cut')
                with mock.patch.object(p, 'atomic', side_effect=write), \
                     mock.patch.object(p, 'replace_image', side_effect=publish), \
                     mock.patch.object(p, 'save_manifest', side_effect=journal):
                    if boundary == 'candidate':
                        self.build.side_effect, build = KeyboardInterrupt('candidate cut'), self.build.side_effect
                    try:
                        with self.assertRaises(KeyboardInterrupt):
                            c.apply(opt_in=True)
                    finally:
                        if boundary == 'candidate':
                            self.build.side_effect = build
                c.apply(opt_in=True)
                p.verify_ownership(self.tx.manifest())
                self.assertEqual(self.tx.manifest()['phase'], 'awaiting_reboot')
                self.assertEqual(self.tx.manifest()['backups'], old['backups'])

    def test_upgrade_still_refuses_module_loss(self):
        self.previous_owner()
        before = {k: (self.tx.boot / ('initrd.img-' + k)).read_bytes() for k in self.tx.kernels}
        self.proof.side_effect = lambda kernel, image, nonce: dict(initrd_sha256=p.sha_file(image),
            kernel_modules=[], archive_projection_sha256='c' * 64)
        with self.assertRaisesRegex(ValueError, 'loses non-network modules'):
            c.apply(opt_in=True)
        self.assertEqual(before, {k: (self.tx.boot / ('initrd.img-' + k)).read_bytes() for k in self.tx.kernels})

    def test_upgrade_refuses_changed_backup_image_or_unrelated_boot_snapshot(self):
        old = self.previous_owner()
        for kind in ('backup', 'image', 'before'):
            with self.subTest(kind=kind):
                value = copy.deepcopy(old)
                if kind == 'backup':
                    value['backups'][self.tx.kernels[0]]['sha256'] = 'f' * 64
                elif kind == 'image':
                    value['images'][self.tx.kernels[0]]['sha256'] = 'f' * 64
                else:
                    value['before']['administrator-policy'] = 'f' * 64
                p.save_manifest(value)
                with self.assertRaises(ValueError):
                    c.apply(opt_in=True)
                self.assertEqual(self.tx.manifest(), value)
                self.assertEqual(json.loads(c.SOURCE_STAMP.read_bytes())['policy_sha256'], PREVIOUS[0][0])

    def test_interrupted_mixed_generation_can_rollback_or_uninstall(self):
        old = self.previous_owner()
        atomic = p.atomic
        def cut(path, raw, mode):
            # The build hook is the first owned file whose bytes differ from
            # the package-path generation. Stop before that write so the
            # durable building phase still matches the previous owner.
            if path == c.BUILD_HOOK:
                raise KeyboardInterrupt('before restamp')
            atomic(path, raw, mode)
        with mock.patch.object(p, 'atomic', side_effect=cut), self.assertRaises(KeyboardInterrupt):
            c.apply(opt_in=True)
        mixed = self.tx.manifest()
        self.assertEqual(mixed['phase'], 'building')
        # The upgrade manifest names the policy-owned helpers, but the cut is
        # before they are written. A partial read still accepts the previous
        # hook bytes; a complete read refuses the missing helper.
        p.verify_ownership(mixed, partial=True, allow_previous=True)
        with self.assertRaises(ValueError):
            p.verify_ownership(mixed)
        # A rollback interrupted after its first publication must also allow
        # the still-old stamp in the durable rolling_back phase.
        replace = p.replace_image
        def publish(*args):
            replace(*args)
            raise KeyboardInterrupt('inverse cut')
        with mock.patch.object(p, 'replace_image', side_effect=publish), self.assertRaises(KeyboardInterrupt):
            c.rollback()
        c.rollback()
        self.assertEqual(self.tx.manifest()['phase'], 'rolled_back')
        with mock.patch.object(c, 'build_normal', side_effect=self.normal):
            c.uninstall()
        self.assertEqual(self.tx.manifest()['phase'], 'removed')


class NativeClassicExtension(unittest.TestCase):
    def setUp(self):
        import aegis_initrd_classic as classic
        self.classic = classic
        self.value = dict(schema='aegis_cloud_inert_classic_factory_v1', late_script='gate', hook='hook',
            closure_sha256='a' * 64, whole_image_verified=False, host_admission=False,
            files={name: dict(mode=REG, uid=0, gid=0, nlink=1, size=1, sha256='b' * 64)
                for name in ('program', 'loader', 'manifest')}, sources={'/program': '/source', '/loader': '/loader-source'})

    def call(self, value, entries=None):
        with mock.patch.object(p, '_cloud_native_path', return_value=Path('/native')), \
             mock.patch.object(p, '_cloud_native_action', return_value=value) as invoked:
            result = self.classic.native_cloud_extension('a' * 64, b'original', entries)
        return result, invoked.call_args

    def test_strict_factory_response_is_projection_only_and_streamed_size_reaches_native(self):
        result, args = self.call(self.value)
        self.assertEqual(result, self.value)
        self.assertEqual(args.args[1], 'factory-classic')
        entries = {'large': dict(mode=REG, nlink=1, data=p.StreamedBody(2 << 20, 'c' * 64))}
        _, args = self.call(self.value, entries)
        self.assertEqual(args.args[1], 'verify-classic-extension')
        projected = json.loads(args.kwargs['data'])['entries']['large']
        self.assertEqual(projected, dict(mode=REG, uid=0, gid=0, nlink=1, size=2 << 20, sha256='c' * 64))

    def test_malformed_factory_cannot_supply_a_large_archive_role(self):
        changes = [dict(extra=0), dict(whole_image_verified=True), dict(host_admission=True),
            dict(closure_sha256='bad'), dict(files={}), dict(sources={}), dict(late_script=None)]
        for fields in changes:
            with self.subTest(fields=fields), self.assertRaises((ValueError, TypeError)):
                self.call({**self.value, **fields})
        for key, wrong in [('extra', 0), ('size', True), ('size', -1), ('size', p.MAX_ENTRY + 1),
                ('mode', stat.S_IFLNK | 0o777), ('uid', 1), ('gid', 1), ('nlink', 2), ('sha256', 'bad')]:
            value = copy.deepcopy(self.value)
            value['files']['program'][key] = wrong
            with self.subTest(field=key, wrong=wrong), self.assertRaises(ValueError):
                self.call(value)
        for error in (TimeoutError('timeout'), OSError('unreadable')):
            with mock.patch.object(p, '_cloud_native_path', return_value=Path('/native')), \
                 mock.patch.object(p, '_cloud_native_action', side_effect=error), self.assertRaises(type(error)):
                self.classic.native_cloud_extension('a' * 64, b'original')



class NativeClassicArchiveStreaming(unittest.TestCase):
    def test_native_large_role_is_exact_and_cannot_widen_dracut_or_metadata_reads(self):
        raw = b'x' * (p.MAX_MEMORY_ENTRY + 1)
        name = 'usr/lib/aegis/cloud-inert/aegis-debian13'
        leaf = dict(mode=REG | 0o111, uid=0, gid=0, nlink=1,
                    size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / 'image'
            image.write_bytes(cpio([(name, raw, leaf['mode'])]))
            with self.assertRaisesRegex(ValueError, 'unreviewed large'):
                p.archive_entries(image, profile=p.CLASSIC_PROFILE_AMD64)
            result = p.archive_entries(image, profile=p.CLASSIC_PROFILE_AMD64, native_roles={name: leaf})
            self.assertEqual(result[name]['data'], p.StreamedBody(len(raw), leaf['sha256']))
            for field, value in (('size', len(raw) + 1), ('sha256', '0' * 64), ('mode', REG)):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    p.archive_entries(image, profile=p.CLASSIC_PROFILE_AMD64, native_roles={name: {**leaf, field: value}})
            with self.assertRaises(ValueError):
                p.archive_entries(image, native_roles={name: leaf})
            with self.assertRaises(ValueError):
                p.archive_entries(image, profile=p.CLASSIC_PROFILE_AMD64, native_roles={name: leaf},
                    metadata_payloads=frozenset(('usr/lib/dracut/modules.txt', 'etc/aegis-initrd-id')))
            image.write_bytes(cpio([(name + '-other', raw, leaf['mode'])]))
            with self.assertRaisesRegex(ValueError, 'unreviewed large'):
                p.archive_entries(image, profile=p.CLASSIC_PROFILE_AMD64, native_roles={name: leaf})


if __name__ == '__main__':
    unittest.main()
