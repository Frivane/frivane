"""Synthetic B-14 metadata only; no root, installed secrets, or services needed."""
import ast
import hashlib
import grp
import importlib.util
import json
import os
import shutil
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
CLIENT = 'var/lib/aegis-install/client'
VIEW = CLIENT + '/gateway-b14-private-view'
JOURNAL = CLIENT + '/gateway-b14.private-view.json'
UID, GID = 45671, 45672
SPEC = importlib.util.spec_from_file_location(
    'b14_auto', ROOT / 'scripts/lib/aegis_installer_auto_v2.py')
AUTO = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUTO)


def removal():
    text = (ROOT / 'scripts/purge-installed-aegis.sh').read_text()
    block = text.split('# >>> AEGIS fail-closed tree removal', 1)[1].split(
        '# <<< AEGIS fail-closed tree removal', 1)[0]
    scope = {}
    exec(compile(block.split('\n', 1)[1], '<purge-fs>', 'exec'), scope)
    return scope


class PrivateView(unittest.TestCase):
    def patch(self, *args, **kwargs):
        patcher = mock.patch.object(*args, **kwargs)
        result = patcher.start()
        self.addCleanup(patcher.stop)
        return result

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.view = self.root / VIEW
        self.view.mkdir(parents=True, mode=0o700)
        self.view.chmod(0o700)
        for name in ('content', 'content/bundle', 'content/identity', 'content/state', 'content/log'):
            (self.view / name).mkdir(mode=0o700)
            (self.view / name).chmod(0o700)
        self.members = {name: {'source': '/synthetic/' + name,
                              'source_sha256': 'a' * 64, 'view_sha256': 'b' * 64}
                        for name in ('client.toml', 'gateway-capability.json', 'gateway-b14.json',
                                     'bundle/bundle.json', 'bundle/outer-ca.pem',
                                     'bundle/inner-ca.pem', 'bundle/device-ca.pem',
                                     'identity/identity.json', 'identity/device.key',
                                     'identity/device.pem', 'identity/bundle-profile.sha256',
                                     'identity/.lock')}
        for name in self.members:
            path = self.view / 'content' / name
            path.write_bytes(b'synthetic, never read\n')
            path.chmod(0o600)
        self.record = dict(schema='aegis_b14_private_view_v1', status='ready',
                           boot_id='synthetic-boot', uid=UID, gid=GID,
                           members=self.members, nonce='c' * 24)
        self.journal = self.root / JOURNAL
        self.save()
        self.scope = removal()
        # Simulate service ownership without chown/root. All other metadata,
        # held descriptors, traversal, renames and removals are real.
        self.foreign = {}
        self.service_fds = {}
        self.refresh_service_inodes()
        original_stat, original_fstat = os.stat, os.fstat

        def metadata(row):
            fields = self.foreign.get((row.st_dev, row.st_ino))
            if fields:
                return SimpleNamespace(**{name: fields.get(name, getattr(row, name))
                                          for name in dir(row) if name.startswith('st_')})
            return row

        self.patch(os, 'stat', side_effect=lambda *a, **k: metadata(original_stat(*a, **k)))
        self.patch(os, 'fstat', side_effect=lambda *a, **k: metadata(original_fstat(*a, **k)))
        account = SimpleNamespace(pw_uid=UID, pw_gid=GID, pw_name='aegis-gateway')
        self.patch(self.scope['pwd'], 'getpwnam', return_value=account)
        self.patch(self.scope['pwd'], 'getpwuid', return_value=account)
        self.patch(grp, 'getgrgid', return_value=SimpleNamespace(gr_name='aegis-gateway'))

    def refresh_service_inodes(self):
        for path in (self.view / 'content', *(self.view / 'content').rglob('*')):
            # Pin each synthetic inode until cleanup. After unlink, Linux may
            # otherwise reuse its number for the quarantine and incorrectly
            # inherit this fixture's service-owner metadata. No bytes are read.
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            self.addCleanup(os.close, fd)
            row = os.fstat(fd)
            identity = row.st_dev, row.st_ino
            self.service_fds[identity] = fd
            self.foreign[identity] = {'st_uid': UID, 'st_gid': GID}

    def save(self):
        self.journal.write_text(json.dumps(self.record, sort_keys=True) + '\n')
        self.journal.chmod(0o600)

    def inspect(self, points=()):
        return self.scope['inspect'](str(self.root), CLIENT, points, str(self.root))

    def retire(self):
        tag = hashlib.sha256(self.journal.read_bytes()).hexdigest()[:24]
        target = self.view.with_name(self.view.name + '.retired.' + tag)
        self.view.rename(target)
        self.view = target
        self.record.update(status='retired', archive='/' + CLIENT + '/' + target.name)
        self.save()
        target_journal = self.journal.with_name(self.journal.name + '.retired.' + tag)
        self.journal.rename(target_journal)
        self.journal = target_journal

    def test_legal_live_and_retired_reach_opt_out_without_payload_reads(self):
        for retired in (False, True):
            with self.subTest(retired=retired):
                if retired:
                    self.retire()
                original_open = os.open

                def no_payload(path, flags, *args, **kwargs):
                    info = os.stat(path, dir_fd=kwargs.get('dir_fd'), follow_symlinks=False)
                    if not stat.S_ISDIR(info.st_mode) and str(path) != self.journal.name:
                        raise AssertionError('payload opened: ' + str(path))
                    return original_open(path, flags, *args, **kwargs)

                effects = []
                with mock.patch.object(os, 'open', side_effect=no_payload):
                    plan = self.inspect()
                    effects.append('opt-out')
                    self.scope['release'](plan)
                self.assertEqual(effects, ['opt-out'])

    def test_identity_roster_matches_the_gateway_producer(self):
        tree = ast.parse((ROOT / 'scripts/lib/aegis_gateway_control.py').read_text())
        value = next(node.value.args[0] for node in tree.body
                     if isinstance(node, ast.Assign) and any(
                         isinstance(target, ast.Name) and target.id == 'IDENTITY_ROSTER'
                         for target in node.targets))
        self.assertEqual(self.scope['B14_IDENTITY'], frozenset(ast.literal_eval(value)))

    def test_auto_cli_reaches_gateway_only_after_legal_admission(self):
        def preflight():
            try:
                plan = self.inspect()
                self.scope['release'](plan)
            except self.scope['Refused'] as error:
                raise AUTO.Refused() from error

        with mock.patch.object(AUTO, 'recover_retained_identity_before_uninstall', return_value=False), \
             mock.patch.object(AUTO, '_uninstall_preflight', side_effect=preflight), \
             mock.patch.object(AUTO, '_uninstall_gateway_preflight', side_effect=AUTO.Refused()) as gateway:
            self.assertEqual(AUTO.main(['uninstall']), 1)
            gateway.assert_called_once_with()
            gateway.reset_mock()
            self.record['uid'] += 1
            self.save()
            self.assertEqual(AUTO.main(['uninstall']), 1)
            gateway.assert_not_called()

    def test_foreign_paths_and_metadata_refuse_before_opt_out(self):
        mutations = ('sibling', 'renamed-view', 'symlink', 'hardlink', 'uid', 'gid',
                     'mode', 'journal-owner', 'journal-mode', 'account', 'missing-account',
                     'roster', 'empty-roster', 'missing-journal', 'mount', 'partial-mountinfo',
                     'file-owner', 'file-mode', 'root-mode', 'ancestor-link', 'extra-file',
                     'recycled-uid', 'recycled-gid', 'missing-group', 'journal-mount', 'sibling-file')
        # Each mutation gets an independent real tree and metadata simulation.
        for hazard in mutations:
            with self.subTest(hazard=hazard):
                case = PrivateView()
                case.setUp()
                try:
                    case.assert_hazard(hazard)
                finally:
                    case.doCleanups()

    def assert_hazard(self, hazard):
        points = ()
        leaf = self.view / 'content/identity/device.key'
        if hazard == 'sibling':
            path = self.root / CLIENT / 'foreign'
            path.mkdir(mode=0o700)
            row = path.stat()
            self.foreign[row.st_dev, row.st_ino] = {'st_uid': UID}
        elif hazard == 'sibling-file':
            path = self.root / CLIENT / 'foreign-receipt.json'
            path.write_text('synthetic')
            row = path.stat()
            self.foreign[row.st_dev, row.st_ino] = {'st_uid': UID}
        elif hazard == 'renamed-view':
            self.view.rename(self.view.with_name('gateway-b14-private-view-impostor'))
        elif hazard == 'symlink':
            leaf.unlink()
            leaf.symlink_to('device.pem')
        elif hazard == 'hardlink':
            os.link(leaf, self.root / 'outside')
        elif hazard in ('uid', 'gid'):
            row = (self.view / 'content').stat()
            self.foreign[row.st_dev, row.st_ino]['st_' + hazard] = UID + 9
        elif hazard == 'mode':
            (self.view / 'content').chmod(0o750)
        elif hazard == 'journal-owner':
            row = self.journal.stat()
            self.foreign[row.st_dev, row.st_ino] = {'st_uid': UID}
        elif hazard == 'journal-mode':
            self.journal.chmod(0o644)
        elif hazard == 'account':
            self.record['uid'] += 1
            self.save()
        elif hazard == 'missing-account':
            self.scope['pwd'].getpwnam.side_effect = KeyError('aegis-gateway')
        elif hazard == 'recycled-uid':
            self.scope['pwd'].getpwuid.return_value = SimpleNamespace(pw_name='foreign')
        elif hazard == 'recycled-gid':
            grp.getgrgid.return_value = SimpleNamespace(gr_name='foreign')
        elif hazard == 'missing-group':
            grp.getgrgid.side_effect = KeyError(GID)
        elif hazard == 'journal-mount':
            points = (str(self.journal),)
        elif hazard in ('roster', 'empty-roster'):
            self.record['members'] = {} if hazard == 'empty-roster' else {'../escape': {}}
            self.save()
        elif hazard == 'missing-journal':
            self.journal.unlink()
        elif hazard == 'mount':
            points = (str(self.view / 'content'),)
        elif hazard == 'partial-mountinfo':
            table = self.root / 'mountinfo'
            table.write_text('1 0 1:1 / / rw - fixture fixture rw')
            with self.assertRaises(self.scope['Refused']):
                self.scope['mount_points'](str(table))
            return
        elif hazard == 'file-owner':
            row = leaf.stat()
            self.foreign[row.st_dev, row.st_ino]['st_uid'] = UID + 9
        elif hazard == 'file-mode':
            leaf.chmod(0o644)
        elif hazard == 'root-mode':
            self.view.chmod(0o755)
        elif hazard == 'ancestor-link':
            parent = self.root / CLIENT
            parent.rename(parent.with_name('client-away'))
            parent.symlink_to('client-away', target_is_directory=True)
        elif hazard == 'extra-file':
            (self.view / 'content/foreign').write_text('synthetic')
        with self.assertRaises(self.scope['Refused']):
            self.inspect(points)
        self.assertTrue(self.journal.exists() or hazard == 'missing-journal')

    def test_live_and_retired_remove_and_resume(self):
        self.retire()
        # Simulate a prior stopped deletion: a retired archive may be partial.
        (self.view / 'content/identity/device.key').unlink()
        plan = self.inspect()
        try:
            self.scope['erase'](*plan)
        finally:
            self.scope['release'](plan)
        self.assertFalse((self.root / CLIENT).exists())

    def test_unlinked_service_inode_cannot_alias_quarantine(self):
        leaf = self.view / 'content/identity/device.key'
        row = leaf.stat()
        identity = row.st_dev, row.st_ino
        leaf.unlink()
        held = os.fstat(self.service_fds[identity])
        self.assertEqual((held.st_dev, held.st_ino), identity)
        self.assertEqual(held.st_nlink, 0)
        self.assertEqual((held.st_uid, held.st_gid), (UID, GID))
        parent = os.open(self.root / 'var/lib/aegis-install', self.scope['DIRECTORY'])
        self.addCleanup(os.close, parent)
        self.assertEqual(os.fstat(parent).st_dev, row.st_dev)
        quarantine = self.scope['open_quarantine'](parent, row.st_dev)
        try:
            info = os.fstat(quarantine[0])
            self.assertNotIn((info.st_dev, info.st_ino), self.foreign)
            self.assertEqual(info.st_uid, os.geteuid())
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o700)
            self.assertEqual(info.st_dev, row.st_dev)
        finally:
            self.scope['close_quarantine'](parent, quarantine)

    def test_live_removal(self):
        plan = self.inspect()
        try:
            self.scope['erase'](*plan)
        finally:
            self.scope['release'](plan)
        self.assertIsNone(self.inspect())

    def test_archive_hash_and_exact_journal_name(self):
        self.retire()
        self.record['archive'] = self.record['archive'][:-24] + 'f' * 24
        self.save()
        with self.assertRaises(self.scope['Refused']):
            self.inspect()

    def test_prior_boot_journal_binds_the_same_retired_archive(self):
        self.retire()
        target = self.journal.with_name(Path(JOURNAL).name + '.prior-boot.' + 'd' * 32 + '.' + 'e' * 24)
        self.journal.rename(target)
        self.journal = target
        plan = self.inspect()
        self.scope['release'](plan)
        target.rename(target.with_name(target.name + '.foreign'))
        with self.assertRaises(self.scope['Refused']):
            self.inspect()

    def test_retired_preparing_view_keeps_its_exact_root_service_handoff(self):
        self.record['status'] = 'preparing'
        self.save()
        for path in (self.view / 'content/identity', self.view / 'content/identity/device.key'):
            info = path.stat()
            self.foreign.pop((info.st_dev, info.st_ino))
        self.retire()
        plan = self.inspect()
        try:
            self.scope['erase'](*plan)
        finally:
            self.scope['release'](plan)

    def test_preparing_journal_before_first_directory_is_safe_to_retry(self):
        self.record['status'] = 'preparing'
        self.save()
        shutil.rmtree(self.view)  # only this test's synthetic temporary tree
        plan = self.inspect()
        try:
            self.scope['erase'](*plan)
        finally:
            self.scope['release'](plan)

    def test_rename_crash_before_retired_journal_commit(self):
        tag = hashlib.sha256(self.journal.read_bytes()).hexdigest()[:24]
        self.view.rename(self.view.with_name(self.view.name + '.retired.' + tag))
        plan = self.inspect()
        self.scope['release'](plan)

    def test_retired_archive_gone_before_journal_removal(self):
        self.retire()
        plan = self.inspect()
        try:
            # A crash at the final archive rmdir leaves only its journal.
            original = self.scope['remove_held']

            def stop(fd, name, *args, **kwargs):
                if name == self.journal.name:
                    raise self.scope['Refused']('synthetic crash')
                return original(fd, name, *args, **kwargs)

            with mock.patch.dict(self.scope, remove_held=stop):
                with self.assertRaises(self.scope['Refused']):
                    self.scope['erase'](*plan)
        finally:
            self.scope['release'](plan)
        self.assertFalse(self.view.exists())
        plan = self.inspect()
        try:
            self.scope['erase'](*plan)
        finally:
            self.scope['release'](plan)

    def test_revalidation_refuses_new_same_device_mount(self):
        plan = self.inspect()
        try:
            with mock.patch.dict(self.scope, mount_points=lambda: (str(self.view / 'content'),)):
                with self.assertRaises(self.scope['Refused']):
                    self.scope['erase'](*plan)
            self.assertTrue((self.view / 'content/identity/device.key').exists())
        finally:
            self.scope['release'](plan)

    def test_revalidation_refuses_directory_swap_during_removal(self):
        plan = self.inspect()
        original = self.scope['erase_open']

        def swap(fd, dev, shown, *args, **kwargs):
            if shown == '/' + CLIENT:
                content = self.view / 'content'
                content.rename(self.root / 'kept-content')
                content.mkdir(mode=0o700)
            return original(fd, dev, shown, *args, **kwargs)

        try:
            with mock.patch.dict(self.scope, erase_open=swap):
                with self.assertRaises(self.scope['Refused']):
                    self.scope['erase'](*plan)
            self.assertTrue((self.root / 'kept-content/identity/device.key').exists())
        finally:
            self.scope['release'](plan)

    def test_quarantine_rechecks_exact_owner_and_mode(self):
        plan = self.inspect()
        original = os.rename

        def changed(src, dst, *args, **kwargs):
            result = original(src, dst, *args, **kwargs)
            if src == 'device.key':
                os.chmod(dst, 0o644, dir_fd=kwargs['dst_dir_fd'])
            return result

        try:
            with mock.patch.object(os, 'rename', side_effect=changed):
                with self.assertRaises(self.scope['Refused']):
                    self.scope['erase'](*plan)
            # The changed entry is retained, never unlinked after the failed
            # post-rename metadata check (quarantine is under aegis-install).
            quarantines = list((self.root / 'var/lib/aegis-install').glob('.aegis-quarantine-*'))
            self.assertEqual(len(quarantines), 1)
            self.assertTrue(any(quarantines[0].iterdir()))
        finally:
            self.scope['release'](plan)

    def test_revalidation_refuses_swapped_journal_and_directory(self):
        plan = self.inspect()
        try:
            self.record['uid'] += 1
            self.save()
            with self.assertRaises(self.scope['Refused']):
                self.scope['erase'](*plan)
            self.assertTrue((self.view / 'content/identity/device.key').exists())
        finally:
            self.scope['release'](plan)


if __name__ == '__main__':
    unittest.main()
