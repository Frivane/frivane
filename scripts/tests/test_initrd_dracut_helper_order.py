"""Ubuntu 26.04 dracut apply must not call the client package helper.

The package path appears only after the client DEB and disappears with it.
These checks are rootless: they do not build an initrd or write policy files.
"""
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from initrd_policy_generation_fixtures import COMPOSITE6_OWNED
from public_initrd_fixtures import p
import aegis_initrd_classic as classic

PACKAGE = b'/usr/local/lib/aegis/helpers/lib/aegis_initrd_policy.py'
OWNED = b'/usr/lib/aegis/initrd-policy/aegis_initrd_policy.py'
HELPER_NAMES = (
    'aegis_initrd_policy.py',
    'aegis_initrd_classic.py',
    'aegis_initrd_classic_editions.json',
    'aegis_auto_foreign_policy.py',
    'aegis_auto_ufw_pins.json',
)
CALLER_NAMES = (
    '99-aegis-no-initrd-network.conf',
    'zy-aegis-initrd-assess',
    '00-aegis-initrd-space',
    'zz-aegis-classic-network-policy',
)
OWNED_CALL = b'/usr/lib/aegis/initrd-policy/aegis_initrd_policy.py'
ROOT = Path(__file__).resolve().parents[2]


def bundle_bytes(name):
    return (Path(p.__file__).resolve().parent / name).read_bytes()


def published_bytes(name):
    """Bytes apply writes: the bundle file unchanged, the policy helper included."""
    return bundle_bytes(name)


class DracutHelperOrder(unittest.TestCase):
    def test_current_dracut_files_call_the_policy_owned_helper(self):
        files = p.policy_files()
        for path in (p.DROPIN, p.HOOK, p.PREHOOK):
            raw = files[path]
            self.assertIn(OWNED, raw, path)
            self.assertNotIn(PACKAGE, raw, path)
        self.assertIn(b'network-drivers)" || exit 1\n', files[p.DROPIN])
        self.assertIn(b'ldconfig-build', files[p.DROPIN])
        self.assertIn(b'kernel-hook', files[p.HOOK])
        self.assertIn(b'kernel-preflight', files[p.PREHOOK])

    def test_owned_helpers_are_the_bundle_bytes_and_are_in_the_removal_set(self):
        files = p.policy_files()
        for name in HELPER_NAMES:
            path = p.POLICY_LIB / name
            self.assertEqual(files[path], published_bytes(name), name)
            self.assertEqual(hashlib.sha256(files[path]).hexdigest(),
                             hashlib.sha256(published_bytes(name)).hexdigest())
        self.assertTrue(set(p.POLICY_LIB / name for name in HELPER_NAMES) <= set(files))

    def test_package_path_generation_remains_a_removable_predecessor(self):
        short = p.policy_files(short_start=True, package_helper=True)
        current_package = p.policy_files(package_helper=True)
        self.assertEqual(p.policy_hashes(short), COMPOSITE6_OWNED)
        self.assertIn(PACKAGE, current_package[p.DROPIN])
        self.assertIn(PACKAGE, current_package[p.HOOK])
        self.assertNotIn(p.POLICY_HELPER, current_package)
        previous = [p.policy_hashes(item) for item in p.previous_policy_files()]
        self.assertIn(COMPOSITE6_OWNED, previous)
        self.assertIn(p.policy_hashes(current_package), previous)
        owned = p.policy_hashes(p.policy_files())
        self.assertNotEqual(owned, p.policy_hashes(current_package))

    def test_missing_bundle_helper_refuses_with_a_typed_action_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in HELPER_NAMES:
                if name == 'aegis_auto_foreign_policy.py':
                    continue
                (root / name).write_bytes(bundle_bytes(name))
            marker = root / 'must-not-appear'
            with self.assertRaises(ValueError) as caught:
                p.release_helper_bytes(str(root))
            message = str(caught.exception)
            self.assertIn(p.HELPER_UNVERIFIED, message)
            self.assertIn('aegis_auto_foreign_policy.py', message)
            self.assertIn('trusted release bundle', message)
            self.assertIn('Do not install the client package', message)
            self.assertFalse(marker.exists())
            self.assertFalse((root / 'aegis_auto_foreign_policy.py').exists())

    def test_symlink_and_group_writable_bundle_helpers_refuse(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in HELPER_NAMES:
                (root / name).write_bytes(bundle_bytes(name))
            target = root / 'aegis_initrd_policy.py'
            target.rename(root / 'real-policy')
            target.symlink_to('real-policy')
            with self.assertRaisesRegex(ValueError, p.HELPER_UNVERIFIED):
                p.release_helper_bytes(str(root))
            target.unlink()
            (root / 'real-policy').rename(target)
            os.chmod(target, 0o664)
            with self.assertRaisesRegex(ValueError, p.HELPER_UNVERIFIED):
                p.release_helper_bytes(str(root))

    def test_apply_checks_the_bundle_before_probes_or_writes(self):
        def refused(*_args, **_kwargs):
            raise AssertionError('apply probed or wrote before the helper check')

        with mock.patch.object(
                p, 'release_helper_bytes',
                side_effect=ValueError(
                    p.HELPER_UNVERIFIED + ': missing aegis_initrd_policy.py beside the apply '
                    'command. Run initrd-policy apply from the trusted release bundle. '
                    'Do not install the client package first.')), \
             mock.patch.object(p.os, 'geteuid', return_value=0), \
             mock.patch.object(p, 'detect_local_root', side_effect=refused), \
             mock.patch.object(p, 'command', side_effect=refused), \
             mock.patch.object(p, 'save_manifest', side_effect=refused), \
             mock.patch.object(p, 'atomic', side_effect=refused):
            with self.assertRaisesRegex(ValueError, p.HELPER_UNVERIFIED) as caught:
                p.apply(opt_in=True)
        self.assertIn('trusted release bundle', str(caught.exception))
        self.assertIn('Do not install the client package', str(caught.exception))

    def test_dracut_build_failure_reports_a_sanitized_stderr_tail(self):
        class Proc:
            returncode = 1

        def run(_args, **kwargs):
            err = kwargs['stderr']
            self.assertIsNot(err, subprocess.DEVNULL)
            err.write(b"can't open file '/usr/bin/python3' [Errno 2]\n"
                      b"see /srv/owner/secret and /trusted/aegis-release/scripts/lib/x\n")
            return Proc()

        with mock.patch.object(p.subprocess, 'run', side_effect=run):
            with self.assertRaises(ValueError) as caught:
                p.build_candidate('fixture-dracut-order', nonce='ab')
        message = str(caught.exception)
        self.assertIn('dracut build failed; retained candidate and original: ', message)
        self.assertIn('/usr/bin/python3', message)
        self.assertNotIn('/srv/owner', message)
        self.assertNotIn('/trusted/', message)
        self.assertNotIn('secret', message)
        self.assertLessEqual(len(message), 520)

    def test_stderr_tail_is_bounded_and_keeps_only_system_paths(self):
        raw = b'/usr/lib/dracut ' + (b'A' * 800) + b' /var/tmp/dracut.abcdef /srv/later/note'
        tail = p.public_dracut_tail(raw)
        self.assertLessEqual(len(tail), 400)
        self.assertNotIn('/srv/later', tail)
        self.assertIn('/var/tmp/dracut.abcdef', tail)

    def test_classic_current_hooks_use_the_same_owned_helper(self):
        for profile in p.CLASSIC_PROFILES:
            files = classic.owned_policy_files(profile=profile)
            blob = b'\n'.join(files[path] for path in files
                              if path in (classic.BUILD_HOOK, p.HOOK, p.PREHOOK))
            self.assertIn(OWNED, blob, profile)
            self.assertNotIn(PACKAGE, blob, profile)
            for name in HELPER_NAMES:
                self.assertEqual(files[p.POLICY_LIB / name], published_bytes(name))
        self.assertIn(PACKAGE, classic.PREVIOUS_BUILD_HOOKS[1])
        self.assertIn(PACKAGE, classic.PREVIOUS_KERNEL_HOOK)

    def test_classic_apply_checks_the_bundle_before_helper_install(self):
        def refused(*_args, **_kwargs):
            raise AssertionError('classic apply wrote before the helper check')

        with mock.patch.object(
                p, 'release_helper_bytes',
                side_effect=ValueError(
                    p.HELPER_UNVERIFIED + ': missing aegis_initrd_classic.py beside the apply '
                    'command. Run initrd-policy apply from the trusted release bundle. '
                    'Do not install the client package first.')), \
             mock.patch.object(p.os, 'geteuid', return_value=0), \
             mock.patch.object(classic, 'ensure_helpers', side_effect=refused), \
             mock.patch.object(p, 'detect_local_root', side_effect=refused), \
             mock.patch.object(p, 'save_manifest', side_effect=refused), \
             mock.patch.object(p, 'atomic', side_effect=refused):
            with self.assertRaisesRegex(ValueError, p.HELPER_UNVERIFIED):
                classic.apply(opt_in=True)


def caller_without_helper(store):
    """A caller that names the policy helper while that file is absent."""
    helper = p.POLICY_LIB / 'aegis_initrd_policy.py'
    missing = []
    for path, raw in store.items():
        if Path(path).name not in CALLER_NAMES or OWNED_CALL not in raw:
            continue
        if helper not in store:
            missing.append(path)
    return missing


class DracutHelperOrderRound2(unittest.TestCase):
    def test_dracut_dict_lists_helpers_before_every_caller(self):
        order = list(p.policy_files())
        helper_at = max(order.index(p.POLICY_LIB / name) for name in HELPER_NAMES)
        caller_at = min(order.index(path) for path in (p.DROPIN, p.HOOK, p.PREHOOK))
        self.assertLess(helper_at, caller_at)

    def test_classic_dict_lists_helpers_before_every_caller(self):
        for profile in p.CLASSIC_PROFILES:
            order = list(classic.owned_policy_files(profile=profile))
            helper_at = max(order.index(p.POLICY_LIB / name) for name in HELPER_NAMES)
            caller_at = min(order.index(path) for path in (
                classic.BUILD_HOOK, p.HOOK, p.PREHOOK))
            self.assertLess(helper_at, caller_at, profile)

    def test_every_publish_and_rollback_prefix_has_no_dangling_caller(self):
        for label, files in (
                ('dracut', p.policy_files()),
                *[(profile, classic.owned_policy_files(profile=profile))
                  for profile in p.CLASSIC_PROFILES]):
            order = p.publication_sequence(files)
            self.assertEqual(set(order), set(files), label)
            store = {}
            for path in order:
                store[path] = files[path]
                self.assertEqual(caller_without_helper(store), [], (label, path))
            for path in reversed(order):
                store.pop(path)
                self.assertEqual(caller_without_helper(store), [], (label, path))

    def test_interrupt_at_every_write_restores_the_prior_tree(self):
        files = p.policy_files()
        order = p.publication_sequence(files)
        initial = {p.DROPIN: b'previous drop-in does not call the owned helper\n'}
        for stop in range(1, len(order) + 1):
            store = dict(initial)
            state = {'armed': False, 'attempts': 0}

            def write(path, raw, mode, store=store, state=state, stop=stop):
                if not state['armed']:
                    state['attempts'] += 1
                    if state['attempts'] == stop:
                        state['armed'] = True
                        raise OSError('publish interrupted at step %s' % stop)
                    store[path] = bytes(raw)
                    return
                store[path] = bytes(raw)

            def remove(path, store=store, state=state):
                self.assertTrue(state['armed'])
                store.pop(path, None)

            with self.assertRaises(OSError):
                p.commit_owned_files(
                    files, lambda _path: 0o644, read=store.get, write=write, remove=remove)
            self.assertEqual(store, initial, stop)
            self.assertEqual(caller_without_helper(store), [], stop)

    def test_interrupt_during_rollback_leaves_no_dangling_caller(self):
        files = p.policy_files()
        order = p.publication_sequence(files)
        for stop in range(2, len(order) + 1):
            for rollback_stop in range(1, stop):
                store = {}
                state = {'armed': False, 'attempts': 0, 'rollback': 0}

                def write(path, raw, mode, store=store, state=state, stop=stop,
                          rollback_stop=rollback_stop):
                    if not state['armed']:
                        state['attempts'] += 1
                        if state['attempts'] == stop:
                            state['armed'] = True
                            raise OSError('publish interrupted')
                        store[path] = bytes(raw)
                        return
                    state['rollback'] += 1
                    if state['rollback'] == rollback_stop:
                        raise OSError('rollback interrupted')
                    store[path] = bytes(raw)

                def remove(path, store=store, state=state, rollback_stop=rollback_stop):
                    self.assertTrue(state['armed'])
                    state['rollback'] += 1
                    if state['rollback'] == rollback_stop:
                        raise OSError('rollback interrupted')
                    store.pop(path, None)

                with self.assertRaises(OSError):
                    p.commit_owned_files(
                        files, lambda _path: 0o644, read=store.get, write=write, remove=remove)
                self.assertEqual(caller_without_helper(store), [], (stop, rollback_stop))

    def test_main_apply_checks_the_bundle_before_any_transaction_change(self):
        events = []
        real_mkdir = Path.mkdir

        def mkdir(self, *args, **kwargs):
            if self == p.BACKUP.parent:
                events.append('mkdir')
                raise OSError('transaction directory before helper check')
            return real_mkdir(self, *args, **kwargs)

        real_os_mkdir = os.mkdir

        def os_mkdir(path, mode=0o777, *, dir_fd=None):
            if Path(path) == p.BACKUP.parent:
                events.append('mkdir')
                raise OSError('transaction directory before helper check')
            if dir_fd is None:
                return real_os_mkdir(path, mode)
            return real_os_mkdir(path, mode, dir_fd=dir_fd)

        real_open = os.open

        def opened(path, flags, *args, **kwargs):
            if str(path).endswith('initrd-policy.lock'):
                events.append('lock')
                raise OSError('lock before helper check')
            return real_open(path, flags, *args, **kwargs)

        refusal = ValueError(
            p.HELPER_UNVERIFIED + ': missing aegis_initrd_policy.py beside the apply '
            'command. Run initrd-policy apply from the trusted release bundle. '
            'Do not install the client package to supply this helper.')
        for backend in ('dracut', 'classic'):
            events.clear()
            argv = ['aegis_initrd_policy.py', 'apply', '--backend', backend, '--opt-in']
            with mock.patch.object(p, 'release_helper_bytes', side_effect=refusal), \
                 mock.patch.object(p, 'classic_host_profile',
                                   return_value=next(iter(p.CLASSIC_PROFILES))), \
                 mock.patch.object(p.os, 'geteuid', return_value=0), \
                 mock.patch.object(Path, 'mkdir', mkdir), \
                 mock.patch.object(os, 'mkdir', os_mkdir), \
                 mock.patch.object(p.os, 'open', opened), \
                 mock.patch.object(sys, 'argv', argv):
                with self.assertRaisesRegex(ValueError, p.HELPER_UNVERIFIED):
                    p.main()
            self.assertEqual(events, [], backend)

    def test_dracut_tail_hides_opt_run_user_and_noncanonical_usr(self):
        raw = (b'fail /opt/private/key /run/user/1000/secret '
               b'/usr/../srv/owner/secret /usr/lib/dracut/dracut')
        tail = p.public_dracut_tail(raw)
        self.assertNotIn('/opt', tail)
        self.assertNotIn('private', tail)
        self.assertNotIn('/run/user', tail)
        self.assertNotIn('/home', tail)
        self.assertNotIn('owner', tail)
        self.assertNotIn('secret', tail)
        self.assertNotIn('/usr/../', tail)
        self.assertIn('/usr/lib/dracut/dracut', tail)
        self.assertIn('[path]', tail)

    def test_policy_helper_directory_mode_ignores_umask(self):
        for mask in (0, 0o022, 0o077):
            with tempfile.TemporaryDirectory() as temporary:
                target = Path(temporary) / 'lib' / 'aegis' / 'initrd-policy'
                old = os.umask(mask)
                try:
                    with mock.patch.object(p, 'POLICY_LIB', target):
                        p.ensure_policy_directory()
                finally:
                    os.umask(old)
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o755, oct(mask))
                self.assertEqual(stat.S_IMODE(target.parent.stat().st_mode), 0o755, oct(mask))
                self.assertFalse(target.is_symlink())


    def test_ubuntu_2604_disables_apt_daily_before_the_marker(self):
        text = (ROOT / 'docs/users/linux/install.md').read_text()
        marker = text.index(
            'install -o root -g root -m 0644 /dev/null /etc/cloud/cloud-init.disabled')
        block = '# Ubuntu 26.04, before the cloud-init marker:'
        self.assertIn(block, text)
        self.assertLess(text.index(block), marker)
        self.assertIn('apt-daily.timer', text[text.index(block):marker])

    def test_update_section_names_the_policy_copy_as_source_of_truth(self):
        text = (ROOT / 'docs/users/linux/install.md').read_text()
        update = text[text.index('## Update and version rollback'):
                      text.index('## Interrupted installation and removal')]
        self.assertIn('initrd_policy_helper_diverged', update)
        self.assertIn('/usr/lib/aegis/initrd-policy', update)
        self.assertIn('source of truth', update)
        self.assertIn('does not rebuild an initrd', update)

    def test_recovery_names_the_policy_helper_directory(self):
        text = (ROOT / 'docs/users/linux/recovery.md').read_text()
        self.assertIn('/usr/lib/aegis/initrd-policy', text)
        self.assertIn('aegis_initrd_policy.py', text)
        self.assertIn('aegis_auto_ufw_pins.json', text)



def _mode(path):
    if not path.exists():
        return None
    return stat.S_IMODE(path.stat().st_mode)


class DracutHelperOrderRound3(unittest.TestCase):
    """Third round: directory mode is exact, and purge does not leave the lock."""

    def test_owned_directory_mode_is_exact_for_four_umasks(self):
        for mask in (0, 0o002, 0o022, 0o077):
            with self.subTest(mask=oct(mask)):
                with tempfile.TemporaryDirectory() as temporary:
                    ancestor = Path(temporary) / 'modules.d'
                    leaf = ancestor / '99aegis-initrd-gate'
                    previous = os.umask(mask)
                    try:
                        created = p.ensure_exact_directory(leaf, 0o755)
                        self.assertEqual(os.umask(mask), mask)
                    finally:
                        os.umask(previous)
                    self.assertEqual(_mode(leaf), 0o755)
                    self.assertEqual(_mode(ancestor), 0o755)
                    self.assertIn(leaf, created)
                    self.assertIn(ancestor, created)
                    self.assertFalse(leaf.is_symlink())

    def test_existing_writable_directory_is_repaired_to_0755(self):
        for bad in (0o777, 0o775, 0o700):
            with self.subTest(bad=oct(bad)):
                with tempfile.TemporaryDirectory() as temporary:
                    leaf = Path(temporary) / '99aegis-initrd-gate'
                    leaf.mkdir()
                    os.chmod(leaf, bad)
                    previous = os.umask(0)
                    try:
                        p.ensure_exact_directory(leaf, 0o755)
                        self.assertEqual(os.umask(0), 0)
                    finally:
                        os.umask(previous)
                    self.assertEqual(_mode(leaf), 0o755)

    def test_existing_ancestor_mode_is_not_rewritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            ancestor = Path(temporary) / 'modules.d'
            ancestor.mkdir()
            os.chmod(ancestor, 0o700)
            leaf = ancestor / '99aegis-initrd-gate'
            p.ensure_exact_directory(leaf, 0o755)
            self.assertEqual(_mode(ancestor), 0o700)
            self.assertEqual(_mode(leaf), 0o755)

    def test_atomic_repairs_a_leftover_module_directory(self):
        for bad in (0o777, 0o775):
            with self.subTest(bad=oct(bad)):
                with tempfile.TemporaryDirectory() as temporary:
                    gate = Path(temporary) / '99aegis-initrd-gate'
                    gate.mkdir()
                    os.chmod(gate, bad)
                    previous = os.umask(0 if bad == 0o777 else 0o002)
                    try:
                        with mock.patch.object(p, 'GATE', gate):
                            with self.assertRaises(ValueError):
                                p.atomic(gate / 'module-setup.sh', b'#!/bin/sh\n', 0o755)
                        self.assertEqual(os.umask(0 if bad == 0o777 else 0o002),
                                         0 if bad == 0o777 else 0o002)
                    finally:
                        os.umask(previous)
                    self.assertEqual(_mode(gate), 0o755, oct(bad))

    def test_atomic_does_not_leave_a_umask_mode_parent(self):
        for mask in (0, 0o002, 0o022, 0o077):
            with self.subTest(mask=oct(mask)):
                with tempfile.TemporaryDirectory() as temporary:
                    parent = Path(temporary) / 'modules.d' / '99aegis-initrd-gate'
                    target = parent / 'module-setup.sh'
                    previous = os.umask(mask)
                    try:
                        with self.assertRaises(ValueError):
                            p.atomic(target, b'#!/bin/sh\n', 0o755)
                    finally:
                        os.umask(previous)
                    self.assertIn(_mode(parent), (None, 0o755), oct(mask))
                    self.assertIn(_mode(parent.parent), (None, 0o755), oct(mask))

    def test_transaction_directory_mode_ignores_umask(self):
        real_lstat = Path.lstat

        def lstat(self):
            # The product walks every ancestor to /. On this Mac /var is a
            # symlink, so the double reports a real directory and root.
            info = real_lstat(self)
            mode = stat.S_IFDIR | (stat.S_IMODE(info.st_mode) & ~0o022)
            return SimpleNamespace(st_mode=mode, st_uid=0, st_gid=0)

        for mask in (0, 0o002, 0o022, 0o077):
            with self.subTest(mask=oct(mask)):
                with tempfile.TemporaryDirectory() as temporary:
                    backup = Path(temporary) / 'aegis-install' / 'boot-backup'
                    previous = os.umask(mask)
                    try:
                        with mock.patch.object(p, 'BACKUP', backup), \
                             mock.patch.object(p, 'MANIFEST', backup / 'manifest.json'), \
                             mock.patch.object(Path, 'lstat', lstat), \
                             mock.patch.object(p.os, 'geteuid', return_value=0), \
                             mock.patch.object(p, 'command',
                                               side_effect=AssertionError('host command')), \
                             mock.patch.object(sys, 'argv', ['aegis_initrd_policy.py', 'uninstall']):
                            try:
                                p.main()
                            except Exception as error:
                                self.assertNotIsInstance(error, AssertionError, error)
                        self.assertEqual(_mode(backup.parent), 0o755, oct(mask))
                    finally:
                        os.umask(previous)

    def test_exact_file_mode_ignores_umask(self):
        for mask in (0, 0o002, 0o022, 0o077):
            for mode in (0o600, 0o644, 0o755):
                with self.subTest(mask=oct(mask), mode=oct(mode)):
                    with tempfile.TemporaryDirectory() as temporary:
                        path = Path(temporary) / 'owned'
                        previous = os.umask(mask)
                        try:
                            p.write_exact_file(path, b'exact-mode', mode)
                            self.assertEqual(os.umask(mask), mask)
                        finally:
                            os.umask(previous)
                        self.assertEqual(_mode(path), mode)
                        self.assertEqual(path.read_bytes(), b'exact-mode')

    def test_shell_purge_drops_the_lock_after_cloud_restore(self):
        text = (ROOT / 'scripts/purge-installed-aegis.sh').read_text()
        start = text.index('purge_client_role() {')
        end = text.index('\npurge_shared_packaging_residue() {', start)
        body = text[start:end]
        restore = body.index('restore-cloud --opt-in')
        self.assertIn('initrd-policy.lock', body[restore:])



if __name__ == '__main__':
    unittest.main()
