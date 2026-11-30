#!/usr/bin/env python3
"""Crash/restart fixtures. All key material here is synthetic."""
import os
import json
import ast
import fcntl
from pathlib import Path
import re
import subprocess
import stat
import tempfile
import unittest
from unittest import mock


HELPER = Path(__file__).with_name('purge-installed-aegis.sh')
KEY = b'fake-device-key-for-crash-tests-only\n'
ENROLL = 'gateway-enrollment.failed.' + 'a' * 24


class IdentityJournal(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='aegis-journal-contract-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        os.chmod(self.root, 0o700)
        self.key = self.root / 'var/lib/aegis-identity/client/device.key'
        self.key.parent.mkdir(parents=True, mode=0o700)
        self.key.write_bytes(KEY)
        self.key.chmod(0o600)
        self.note = self.root / 'var/lib/aegis-gateway-recovery' / ENROLL / 'note'
        self.note.parent.mkdir(parents=True, mode=0o700)
        self.note.parent.parent.chmod(0o700)
        self.note.write_bytes(b'fake-enrollment\n')
        self.note.chmod(0o600)
        self.journal = self.root / 'var/lib/aegis-retain-identity'
        self.coordinator = self.root / 'coordinator'
        self.coordinator.write_text(
            '#!/bin/sh\nrm -rf -- "' + str(self.key.parent) + '" "' +
            str(self.note.parent) + '"\n')
        self.coordinator.chmod(0o700)

    def invoke(self, action='run_packaged_client_uninstall', crash=None, injection=''):
        text = HELPER.read_text()
        text = text[text.index('# The packaged coordinator'):text.index('# V2 private owners')]
        # Faults exist only in this synthetic copy, never as production switches.
        text = text.replace('from pathlib import Path\n',
                            'from pathlib import Path\n' + injection + '\n', 1)
        # The journal unit fixture omits the rest of the shell helper. Execute
        # its new read-only gate from the complete source, on this same fixture.
        text = text.replace('bash "${BASH_SOURCE[0]}" client --preflight-only',
                            'AEGIS_PURGE_ROOT="' + str(self.root) + '" '
                            'AEGIS_UNINSTALL_SKIP_ROOT_CHECK=1 bash "' + str(HELPER) +
                            '" client --preflight-only')
        text, count = re.subn(
            r'/usr/bin/python3 -I -B \\\n\s+/usr/local/lib/aegis/helpers/lib/aegis_installer_auto_v2.py uninstall',
            str(self.coordinator), text)
        self.assertEqual(count, 1)
        if crash == 'coordinator':
            # Kill the owning process while it is waiting for the coordinator,
            # after destructive work but BEFORE the coordinator can return.
            self.coordinator.write_text(self.coordinator.read_text() +
                                        'kill -KILL "$PPID"\nexit 99\n')
        elif crash:
            checkpoint = '# journal-checkpoint: ' + crash
            if checkpoint in text:
                text = text.replace(checkpoint, 'os._exit(88)', 1)
            else:
                # Causal predecessor: interrupt its volatile snapshot/restore.
                old = {
                    'snapshot': '  snapshot_retained_client_identity || return $?',
                    'coordinator': '  rc=$?\n  set -e\n  if [[ -n',
                    'restore': '        live.unlink()',
                    'restored': '  rm -rf "${IDENTITY_SNAPSHOT_DIR}"',
                }[crash]
                if crash == 'restore':
                    text = text.replace('    data = source.read_bytes()',
                                        '    os._exit(88)\n    data = source.read_bytes()', 1)
                elif crash == 'coordinator':
                    text = text.replace(old, '  exit 88\n' + old, 1)
                elif crash == 'restored':
                    text = text.replace(old, '  exit 88\n' + old, 1)
                else:
                    self.assertIn(old, text)
                    text = text.replace(old, old + '\n  exit 88', 1)
        script = self.root / 'fixture.sh'
        script.write_text('set -euo pipefail\nPURGE_ROOT=' + str(self.root) +
                          '\nPURGE_TMPDIR=' + str(self.root) +
                          '\nPREFLIGHT_ONLY=0\nRETAIN_DEVICE_IDENTITY=1\nROLE=client\nFORCE=1\n' + text + '\n' + action + '\n')
        return subprocess.run(['bash', str(script)], capture_output=True, text=True, timeout=20)

    def check_crash(self, point):
        result = self.invoke(crash=point)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.journal.is_dir(), 'snapshot is not durable under /var/lib')
        result = self.invoke('recover_retained_client_identity')
        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertEqual(self.key.read_bytes(), KEY)
        self.assertEqual(self.note.read_bytes(), b'fake-enrollment\n')
        self.assertFalse((self.journal / 'active').exists())
        self.assertEqual(self.invoke('recover_retained_client_identity').returncode, 0)

    def test_nested_generic_purge_checks_but_does_not_unlink_retained_identity(self):
        # Observe BEFORE the outer restore can replace the snapshot into place.
        # The inherited, actually locked G7 OFD is the only retain authority.
        inode = self.key.stat().st_ino
        observed = self.root / 'observed-inode'
        self.coordinator.write_text(
            '#!/bin/sh\nset -e\nAEGIS_PURGE_ROOT="' + str(self.root) + '" '
            'AEGIS_UNINSTALL_SKIP_ROOT_CHECK=1 bash "' + str(HELPER) +
            '" client --force\npython3 -c \'import os; '
            'print(os.stat("' + str(self.key) + '").st_ino)\' > "' + str(observed) + '"\n')
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(int(observed.read_text()), inode)
        self.assertEqual(self.key.read_bytes(), KEY)
        self.assertEqual(self.note.read_bytes(), b'fake-enrollment\n')
        self.assertFalse((self.journal / 'active').exists())
        self.assertEqual(self.invoke('recover_retained_client_identity').returncode, 0)

    def test_after_snapshot(self):
        self.check_crash('snapshot')

    def test_short_writes_are_retried_for_every_output(self):
        result = self.invoke(injection='''
real_write = os.write
def short_write(fd, data):
    return real_write(fd, data[:max(1, len(data) // 3)])
os.write = short_write
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.key.read_bytes(), KEY)
        self.assertEqual(self.note.read_bytes(), b'fake-enrollment\n')

    def test_snapshot_bytes_checked_before_destructive_handoff(self):
        result = self.invoke(injection='''
real_write = os.write
def corrupt_write(fd, data):
    raw = bytes(data)
    if raw == b'fake-device-key-for-crash-tests-only\\n':
        raw = b'X' + raw[1:]
    return real_write(fd, raw)
os.write = corrupt_write
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.key.read_bytes(), KEY, 'coordinator ran before snapshot verification')
        self.assertEqual(self.note.read_bytes(), b'fake-enrollment\n')
        self.assertTrue((self.journal / 'active').exists())
        self.assertNotIn('full_erasure=not-claimed', result.stdout)

    def test_restore_fsync_failure_keeps_snapshot(self):
        active = self.pending()
        self.key.unlink()
        result = self.invoke('recover_retained_client_identity', injection='''
real_open, real_fsync = os.open, os.fsync
paths = {}
def tracked_open(path, *args, **kwargs):
    fd = real_open(path, *args, **kwargs)
    paths[fd] = str(path)
    return fd
def failed_sync(fd):
    if paths.get(fd, '').endswith('/device.key'):
        raise OSError(28, 'synthetic ENOSPC')
    return real_fsync(fd)
os.open, os.fsync = tracked_open, failed_sync
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((active / 'f001').read_bytes(), KEY)
        self.assertEqual(self.invoke('recover_retained_client_identity').returncode, 4)
        self.assertEqual(self.key.read_bytes(), KEY)

    def io_injection(self, fault_kind='', fault_index=0, failure='ENOSPC'):
        return '''
import errno
real_open, real_write, real_fsync = os.open, os.write, os.fsync
paths, counts = {}, {'write': 0, 'fsync': 0}
trace = Path(''' + repr(str(self.root / 'io-trace.jsonl')) + ''')
def tracked_open(path, *args, **kwargs):
    fd = real_open(path, *args, **kwargs)
    paths[fd] = str(path)
    return fd
def event(kind, fd):
    counts[kind] += 1
    with trace.open('a') as output:
        output.write(json.dumps([kind, paths.get(fd, '')]) + '\\n')
    if kind == ''' + repr(fault_kind) + ''' and counts[kind] == ''' + repr(fault_index) + ''':
        failure = ''' + repr(failure) + '''
        if failure == 'zero':
            return False
        if failure == 'corrupt':
            return False
        if failure == 'interrupt':
            os._exit(88)
        raise OSError(getattr(errno, failure), 'synthetic private I/O failure')
    return True
def tracked_write(fd, data):
    if not event('write', fd):
        if ''' + repr(failure) + ''' == 'corrupt':
            return real_write(fd, b'X' + bytes(data)[1:])
        return 0
    # Real partial progress before any later injected failure.
    return real_write(fd, data[:max(1, len(data) // 2)])
def tracked_fsync(fd):
    event('fsync', fd)
    return real_fsync(fd)
os.open, os.write, os.fsync = tracked_open, tracked_write, tracked_fsync
'''

    def fault_matrix(self, kind, failures):
        # Enumerate every actual syscall in a successful short-write run, not
        # just named phases. This includes lock, both records, intent, restore,
        # directory publication and final receipt cleanup fsyncs.
        result = self.invoke(injection=self.io_injection())
        self.assertEqual(result.returncode, 0, result.stderr)
        events = [json.loads(line) for line in (self.root / 'io-trace.jsonl').read_text().splitlines()]
        count = sum(event[0] == kind for event in events)
        self.assertGreater(count, 4)
        for failure in failures:
            for index in range(1, count + 1):
                with self.subTest(kind=kind, failure=failure, syscall=index):
                    fixture = IdentityJournal()
                    fixture.setUp()
                    try:
                        result = fixture.invoke(injection=fixture.io_injection(kind, index, failure))
                        self.assertNotEqual(result.returncode, 0, result.stdout)
                        self.assertNotIn('full_erasure=not-claimed', result.stdout)
                        self.assertNotIn(KEY.decode().strip(), result.stderr)
                        self.assertTrue(fixture.journal.is_dir())
                        # At every cut each original secret is still either live
                        # or in its verified full snapshot (often both).
                        for live, name, data in ((fixture.key, 'f001', KEY),
                                                  (fixture.note, 'f003', b'fake-enrollment\n')):
                            candidates = [live, fixture.journal / 'active' / name,
                                          fixture.journal / 'done' / name]
                            self.assertTrue(any(p.is_file() and p.read_bytes() == data for p in candidates))
                        pending = fixture.journal / 'active'
                        if (pending / 'intent.json').exists() or (fixture.journal / 'done').exists():
                            retry = fixture.invoke('recover_retained_client_identity')
                            self.assertIn(retry.returncode, (0, 4), retry.stderr)
                            self.assertEqual(fixture.key.read_bytes(), KEY)
                            self.assertEqual(fixture.note.read_bytes(), b'fake-enrollment\n')
                        elif pending.exists():
                            # An unpublished partial intent cannot authorize
                            # deletion or automatic abandonment of evidence.
                            retry = fixture.invoke()
                            self.assertNotEqual(retry.returncode, 0)
                            self.assertTrue(pending.exists())
                    finally:
                        fixture.doCleanups()

    def test_enospc_eio_zero_and_interrupt_at_every_write(self):
        self.fault_matrix('write', ('ENOSPC', 'EIO', 'zero', 'interrupt'))

    def test_enospc_eio_and_interrupt_at_every_fsync(self):
        self.fault_matrix('fsync', ('ENOSPC', 'EIO', 'interrupt'))

    def test_corrupt_restored_output_keeps_snapshot_and_retry(self):
        self.pending()
        self.key.unlink()
        result = self.invoke('recover_retained_client_identity', injection=self.io_injection('write', 1, 'corrupt'))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.journal / 'active/f001').read_bytes(), KEY)
        self.assertFalse(self.key.exists(), 'unverified temporary bytes were published')
        self.assertEqual(self.invoke('recover_retained_client_identity').returncode, 4)
        self.assertEqual(self.key.read_bytes(), KEY)

    def test_done_rechecks_all_live_files_before_first_snapshot_deletion(self):
        self.assertNotEqual(self.invoke(crash='restored').returncode, 0)
        active, done = self.journal / 'active', self.journal / 'done'
        active.rename(done)
        self.note.write_bytes(b'foreign-fake-enrollment\n')
        result = self.invoke('recover_retained_client_identity')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((done / 'f001').read_bytes(), KEY)
        self.assertEqual((done / 'f003').read_bytes(), b'fake-enrollment\n')

    def test_interrupted_snapshot_cleanup_keeps_receipt_and_is_repeatable(self):
        self.assertNotEqual(self.invoke(crash='restored').returncode, 0)
        (self.journal / 'active').rename(self.journal / 'done')
        result = self.invoke('recover_retained_client_identity', injection='''
real_unlink = Path.unlink
def interrupted_unlink(path, *args, **kwargs):
    real_unlink(path, *args, **kwargs)
    if path.name == 'f001':
        os._exit(88)
Path.unlink = interrupted_unlink
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.journal / 'done/intent.json').is_file())
        self.assertEqual((self.journal / 'done/f003').read_bytes(), b'fake-enrollment\n')
        self.assertEqual(self.key.read_bytes(), KEY)
        self.assertEqual(self.invoke('recover_retained_client_identity').returncode, 4)

    def test_pre_g17_partially_moved_snapshot_is_still_recoverable(self):
        active = self.pending()
        # G7/G10 moved a source into the live path before the next fsync.
        # The version-1 intent remains compatible, including that crash cut.
        os.replace(active / 'f001', self.key)
        self.note.unlink()
        result = self.invoke('recover_retained_client_identity')
        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertEqual(self.key.read_bytes(), KEY)
        self.assertEqual(self.note.read_bytes(), b'fake-enrollment\n')

    def test_during_coordinator(self):
        self.check_crash('coordinator')

    def test_during_restore(self):
        self.check_crash('restore')

    def test_after_restore_before_cleanup(self):
        self.check_crash('restored')

    def pending(self):
        self.assertNotEqual(self.invoke(crash='snapshot').returncode, 0)
        return self.journal / 'active'

    def test_snapshot_private_and_intent_contains_only_metadata(self):
        active = self.pending()
        for path in (self.journal, active):
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)
        for path in active.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        raw = (active / 'intent.json').read_bytes()
        self.assertNotIn(KEY, raw)
        self.assertNotIn(b'fake-enrollment', raw)
        intent = json.loads(raw)
        self.assertTrue(all('origin' in item for item in intent['records']))
        self.assertTrue(all('sha256' in item for item in intent['records'] if item['type'] == 'file'))

    def test_corrupted_snapshot_refuses_without_cleanup(self):
        active = self.pending()
        source = next(active.glob('f*'))
        source.write_bytes(b'changed-fake-key')
        result = self.invoke('recover_retained_client_identity')
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(source.exists())
        self.assertNotIn('changed-fake-key', result.stderr)

    def test_partial_intent_refuses_without_cleanup(self):
        active = self.pending()
        (active / 'intent.json').write_bytes(b'{"private":"fake-secret')
        result = self.invoke('recover_retained_client_identity')
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('fake-secret', result.stderr)
        self.assertTrue(active.exists())

    def test_symlink_snapshot_refuses(self):
        active = self.pending()
        source = next(active.glob('f*'))
        source.unlink()
        source.symlink_to(self.key)
        self.assertNotEqual(self.invoke('recover_retained_client_identity').returncode, 0)
        self.assertTrue(source.is_symlink())

    def test_hardlink_snapshot_refuses(self):
        active = self.pending()
        source = next(active.glob('f*'))
        os.link(source, self.root / 'extra-link')
        self.assertNotEqual(self.invoke('recover_retained_client_identity').returncode, 0)

    def test_public_snapshot_refuses(self):
        active = self.pending()
        next(active.glob('f*')).chmod(0o644)
        self.assertNotEqual(self.invoke('recover_retained_client_identity').returncode, 0)

    def test_missing_snapshot_and_live_refuses(self):
        active = self.pending()
        for source in active.glob('f*'):
            source.unlink()
        self.key.unlink()
        self.assertNotEqual(self.invoke('recover_retained_client_identity').returncode, 0)
        self.assertTrue(active.exists())

    def test_foreign_live_identity_not_overwritten(self):
        active = self.pending()
        self.key.write_bytes(b'new-fake-key')
        self.assertNotEqual(self.invoke('recover_retained_client_identity').returncode, 0)
        self.assertEqual(self.key.read_bytes(), b'new-fake-key')
        self.assertTrue(list(active.glob('f*')))

    def test_unexpected_entry_refuses_before_restoration(self):
        active = self.pending()
        (active / 'foreign').write_bytes(b'fake')
        self.key.unlink()
        self.assertNotEqual(self.invoke('recover_retained_client_identity').returncode, 0)
        self.assertFalse(self.key.exists())

    def test_restore_parent_symlink_refuses(self):
        self.pending()
        self.key.unlink()
        self.key.parent.rmdir()
        self.key.parent.symlink_to(self.root)
        self.assertNotEqual(self.invoke('recover_retained_client_identity').returncode, 0)
        self.assertFalse((self.root / 'device.key').exists())

    def test_coordinator_error_restores_and_propagates_status(self):
        self.coordinator.write_text(self.coordinator.read_text() + 'exit 42\n')
        result = self.invoke()
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertEqual(self.key.read_bytes(), KEY)
        self.assertNotIn('full_erasure', result.stdout)
        self.assertFalse((self.journal / 'active').exists())

    def test_next_purge_without_retain_recovers_and_exits_before_deletion(self):
        self.pending()
        self.key.unlink()
        result = subprocess.run(
            ['bash', str(HELPER), 'client', '--force'], capture_output=True, text=True,
            env={**os.environ, 'AEGIS_PURGE_ROOT': str(self.root),
                 'AEGIS_PURGE_TMPDIR': str(self.root)}, timeout=20)
        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertIn('purge=not-performed', result.stdout)
        self.assertEqual(self.key.read_bytes(), KEY)

    def test_dry_run_refuses_pending_journal_without_mutation(self):
        self.pending()
        self.key.unlink()
        result = subprocess.run(
            ['bash', str(HELPER), 'client'], capture_output=True, text=True,
            env={**os.environ, 'AEGIS_PURGE_ROOT': str(self.root),
                 'AEGIS_PURGE_TMPDIR': str(self.root)}, timeout=20)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.key.exists())

    def test_interrupted_cleanup_is_repeatable(self):
        self.assertNotEqual(self.invoke(crash='restored').returncode, 0)
        active = self.journal / 'active'
        done = self.journal / 'done'
        active.rename(done)
        self.assertEqual(self.invoke('recover_retained_client_identity').returncode, 4)
        self.assertFalse(done.exists())
        # Final interruption: receipt was unlinked, but directory not removed.
        done.mkdir(mode=0o700)
        self.assertEqual(self.invoke('recover_retained_client_identity').returncode, 4)
        self.assertFalse(done.exists())

    def test_nested_purge_admits_only_the_inherited_locked_descriptor(self):
        text = HELPER.read_text()
        text = text[text.index('# The packaged coordinator'):text.index('# Recovery is an explicit')]
        nested = self.root / 'nested.sh'
        nested.write_text('set -euo pipefail\nPURGE_ROOT=' + str(self.root) + '\n' +
                          text + '\nretained_identity_journal owned\n')
        self.coordinator.write_text('#!/bin/sh\nset -e\nbash ' + str(nested) + '\n' +
                                    self.coordinator.read_text().split('\n', 1)[1])
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.key.read_bytes(), KEY)

    def test_concurrent_recovery_refuses_while_coordinator_holds_lock(self):
        fixture = self.root / 'fixture.sh'
        self.coordinator.write_text(
            '#!/bin/sh\nif env -u AEGIS_RETAIN_IDENTITY_LOCK_FD bash ' + str(fixture) +
            '; then exit 77; fi\n' + self.coordinator.read_text().split('\n', 1)[1])
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.key.read_bytes(), KEY)

    def test_uninstall_wrapper_recovers_without_following_erasure(self):
        self.pending()
        self.key.unlink()
        wrapper = HELPER.with_name('aegis-ubuntu-uninstall.sh')
        result = subprocess.run(
            ['bash', str(wrapper), 'purge'], capture_output=True, text=True,
            env={**os.environ, 'AEGIS_UNINSTALL_FAKE_ROOT': str(self.root),
                 'AEGIS_UNINSTALL_SKIP_ROOT_CHECK': '1',
                 'AEGIS_UNINSTALL_PURGE_HELPER': str(HELPER),
                 'AEGIS_PURGE_TMPDIR': str(self.root)}, timeout=20)
        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertIn('purge=not-performed', result.stdout)
        self.assertNotIn('PASS', result.stdout)
        self.assertEqual(self.key.read_bytes(), KEY)

    def coordinator_namespace(self):
        # Execute only the entry recovery functions, never the host coordinator.
        tree = ast.parse(HELPER.with_name('lib').joinpath('aegis_installer_auto_v2.py').read_text())
        names = {'retained_identity_lock_fds', 'recover_retained_identity_before_uninstall', 'main'}
        tree.body = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
        namespace = {'os': os, 're': re, 'Path': mock.Mock(), 'sys': mock.Mock(),
                     'held_root_file': mock.Mock(), 'call_output': mock.Mock(),
                     'stat': stat, 'fcntl': fcntl}
        def need(ok):
            if not ok:
                raise ValueError('refused')
        namespace['need'] = need
        namespace['sys'].platform = 'linux'
        exec(compile(tree, '<isolated-coordinator-recovery>', 'exec'), namespace)
        return namespace

    def test_direct_coordinator_retries_only_recovery(self):
        ns = self.coordinator_namespace()
        ns['retained_identity_lock_fds'] = lambda: ()
        ns['Path'].return_value = self.journal
        self.pending()
        # Held synthetic descriptor stands in for held_root_file's custody,
        # which has its own existing no-follow/owner contracts.
        fd = os.open(self.coordinator, os.O_RDONLY)
        ns['held_root_file'].return_value = fd
        ns['call_output'].return_value = b'retained_identity=recovered purge=not-performed rerun-after-review\n'
        with mock.patch.object(os, 'geteuid', return_value=0):
            self.assertTrue(ns['recover_retained_identity_before_uninstall']())
        self.assertEqual(ns['call_output'].call_args.args[0][-2:], ['client', '--force'])
        self.assertEqual(ns['call_output'].call_args.kwargs['pass_fds'], (fd,))
        self.assertEqual(ns['call_output'].call_args.kwargs['expected_status'], 4)

    def test_direct_uninstall_exit_distinguishes_rollback_from_purge(self):
        ns = self.coordinator_namespace()
        ns['_set_phase'] = mock.Mock()
        ns['parser'] = mock.Mock()
        ns['parser'].return_value.parse_args.return_value.operation = 'uninstall'
        ns['recover_retained_identity_before_uninstall'] = mock.Mock(return_value=True)
        ns['_uninstall_preflight'] = mock.Mock()
        with mock.patch('builtins.print') as output:
            self.assertEqual(ns['main'](['uninstall']), 4)
        output.assert_called_once_with('{"retained_identity":"recovered","purge":"not-performed"}')
        ns['_uninstall_preflight'].assert_not_called()

    def test_recovery_exit_status_is_documented_in_both_shell_helpers(self):
        for helper in (HELPER, HELPER.with_name('aegis-ubuntu-uninstall.sh')):
            with self.subTest(helper=helper.name):
                result = subprocess.run(['bash', str(helper), '--help'],
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertRegex(result.stdout.lower(), r'exit 4:.*purge not performed')

    def test_coordinator_rejects_false_recovery_success(self):
        ns = self.coordinator_namespace()
        ns['retained_identity_lock_fds'] = lambda: ()
        ns['Path'].return_value = self.journal
        self.pending()
        ns['held_root_file'].return_value = os.open(self.coordinator, os.O_RDONLY)
        ns['call_output'].return_value = b'fake success without recovery'
        with mock.patch.object(os, 'geteuid', return_value=0):
            with self.assertRaises(ValueError):
                ns['recover_retained_identity_before_uninstall']()

    def descriptor_fixture(self):
        self.pending()
        ns = self.coordinator_namespace()
        # Only root ownership is represented by the private fixture owner;
        # inode identity and OFD lock behavior below are real kernel operations.
        ns['Path'].return_value.lstat.return_value = mock.Mock(
            st_mode=stat.S_IFDIR | 0o700, st_uid=0)
        ns['held_root_file'].side_effect = lambda *a: os.open(self.journal / 'lock', os.O_RDONLY)
        original = os.open(self.journal / 'lock', os.O_RDONLY)
        fd = fcntl.fcntl(original, fcntl.F_DUPFD_CLOEXEC, 64)
        os.close(original)
        self.addCleanup(os.close, fd)
        return ns, fd

    def test_coordinator_admits_actual_locked_ofd(self):
        ns, fd = self.descriptor_fixture()
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with mock.patch.dict(os.environ, AEGIS_RETAIN_IDENTITY_LOCK_FD=str(fd)):
            self.assertEqual(ns['retained_identity_lock_fds'](), (fd,))

    def test_coordinator_rejects_unlocked_matching_descriptor(self):
        ns, fd = self.descriptor_fixture()
        with mock.patch.dict(os.environ, AEGIS_RETAIN_IDENTITY_LOCK_FD=str(fd)):
            with self.assertRaises(ValueError):
                ns['retained_identity_lock_fds']()

    def test_coordinator_rejects_different_ofd_while_lock_is_held(self):
        ns, fd = self.descriptor_fixture()
        other = os.open(self.journal / 'lock', os.O_RDONLY)
        self.addCleanup(os.close, other)
        fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with mock.patch.dict(os.environ, AEGIS_RETAIN_IDENTITY_LOCK_FD=str(fd)):
            with self.assertRaises(BlockingIOError):
                ns['retained_identity_lock_fds']()

    def test_partial_preparation_refuses_without_coordinator(self):
        active = self.pending()
        (active / 'intent.json').rename(active / 'intent.tmp')
        self.assertNotEqual(self.invoke().returncode, 0)
        self.assertEqual(self.key.read_bytes(), KEY)

    def test_manifest_path_escape_refuses(self):
        active = self.pending()
        path = active / 'intent.json'
        obj = json.loads(path.read_bytes())
        obj['records'][0]['path'] = 'identity/../../outside'
        path.write_text(json.dumps(obj))
        self.assertNotEqual(self.invoke('recover_retained_client_identity').returncode, 0)
        self.assertTrue(active.exists())

    def test_journal_symlink_refuses(self):
        self.pending()
        moved = self.root / 'foreign-journal'
        self.journal.rename(moved)
        self.journal.symlink_to(moved)
        self.assertNotEqual(self.invoke('recover_retained_client_identity').returncode, 0)
        self.assertTrue((moved / 'active').exists())

    def test_public_journal_directory_refuses(self):
        self.pending()
        self.journal.chmod(0o755)
        self.assertNotEqual(self.invoke('recover_retained_client_identity').returncode, 0)


if __name__ == '__main__':
    unittest.main()
