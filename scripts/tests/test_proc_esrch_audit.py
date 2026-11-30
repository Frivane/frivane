"""Portable /proc exit races: ESRCH has ENOENT semantics, never new authority."""
import contextlib
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
from types import SimpleNamespace as NS
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
import aegis_auto_foreign_monitor as monitor
import aegis_auto_guardian as guardian
import aegis_gateway_control as gateway
import aegis_installer_auto_v2 as installer
import device_fullwide_acceptance as fullwide


ERRORS = (FileNotFoundError, ProcessLookupError, PermissionError)


def vanished(kind):
    return kind({FileNotFoundError: errno.ENOENT, ProcessLookupError: errno.ESRCH,
                 PermissionError: errno.EACCES}[kind], 'proc fixture')


def read_race(kind):
    """Opening succeeds; only the subsequent read observes process exit."""
    stream = mock.MagicMock()
    stream.__enter__.return_value = stream
    stream.read.side_effect = vanished(kind)
    return stream


class ProcExitRaces(unittest.TestCase):
    def test_monitor_actor_fd_race_still_requires_original_ofd(self):
        unit = 'aegis-auto-guardian-watchdog.service'
        actor = NS(_alive=lambda fd: True, _pidfd_pid=lambda fd: 4242,
                   Refused=RuntimeError)
        for kind in ERRORS:
            with self.subTest(kind=kind):
                descriptor = mock.Mock()
                descriptor.name = '8'
                descriptor.stat.side_effect = vanished(kind)
                library = NS(pidfd_getfd=mock.Mock())
                with mock.patch.object(monitor, '_borrow_rotation_guard', return_value=None), \
                     mock.patch.object(monitor, 'actor_module', return_value=actor), \
                     mock.patch.object(monitor, 'state', return_value=(b'', {'manager': 'systemd-networkd.service'})), \
                     mock.patch.object(monitor, '_actor_facts', side_effect=lambda name:
                         {'MainPID': '4242', 'ControlPID': '0'} if name == unit else
                         {'MainPID': '0', 'ControlPID': '0'}), \
                     mock.patch.object(monitor, '_LIBC', library), \
                     mock.patch.object(os, 'pidfd_open', create=True, return_value=77), \
                     mock.patch.object(os, 'close'), \
                     mock.patch.object(Path, 'read_text', return_value='0::/system.slice/' + unit + '\n'), \
                     mock.patch.object(os, 'stat', return_value=NS(st_ino=1)), \
                     mock.patch.object(Path, 'iterdir', return_value=iter([descriptor])):
                    if kind is PermissionError:
                        with self.assertRaises(PermissionError):
                            monitor.borrow_actor_guard()
                    else:
                        with self.assertRaises(monitor.LeaseUnavailable):
                            monitor.borrow_actor_guard()
                    library.pidfd_getfd.assert_not_called()

    def test_monitor_transition_fd_race_never_supplies_a_borrowed_guard(self):
        actor = NS(_alive=lambda fd: True, _pidfd_pid=lambda fd: 4242)
        facts = {'MainPID': '4242', 'ControlPID': '0',
                 'ActiveState': 'activating', 'SubState': 'start'}
        for kind in ERRORS:
            with self.subTest(kind=kind):
                descriptor = mock.Mock()
                descriptor.name = '8'
                descriptor.stat.side_effect = vanished(kind)
                getfd = mock.Mock()
                with mock.patch.object(monitor, 'actor_module', return_value=actor), \
                     mock.patch.object(monitor, '_transition_facts', return_value=facts), \
                     mock.patch.object(monitor, '_transition_source'), \
                     mock.patch.object(monitor, 'get_generation', return_value=1), \
                     mock.patch.object(monitor.socket, 'AF_NETLINK', 16, create=True), \
                     mock.patch.object(monitor.socket, 'SOCK_NONBLOCK', 2048, create=True), \
                     mock.patch.object(monitor.socket, 'socket'), \
                     mock.patch.object(os, 'pidfd_open', create=True, return_value=77), \
                     mock.patch.object(os, 'close'), \
                     mock.patch.object(os, 'stat', return_value=NS(st_ino=1)), \
                     mock.patch.object(os.path, 'samefile', return_value=True), \
                     mock.patch.object(Path, 'read_bytes', return_value=b'/usr/bin/python3\0-I\0-B\0' +
                         str(monitor.TRANSITION_SOURCE).encode() + b'\0boot-transition\0'), \
                     mock.patch.object(Path, 'iterdir', return_value=iter([descriptor])), \
                     mock.patch.object(monitor, '_pidfd_getfd', return_value=getfd):
                    # Supply exact identity bytes without bypassing production predicates.
                    with mock.patch.object(Path, 'read_text', autospec=True, side_effect=lambda path, **kw:
                            'Uid:\t0\t0\t0\t0\n' if path.name == 'status' else
                            '0::/system.slice/' + monitor.TRANSITION_UNIT + '\n' if path.name == 'cgroup' else 'boot'):
                        if kind is PermissionError:
                            with self.assertRaises(PermissionError):
                                monitor._wait_authenticated_transition(88, NS(st_dev=7, st_ino=11))
                        else:
                            with self.assertRaisesRegex(ValueError, 'original guard OFD unavailable'):
                                monitor._wait_authenticated_transition(88, NS(st_dev=7, st_ino=11))
                        getfd.assert_not_called()

    def test_gateway_stale_transaction_read_race(self):
        for kind in ERRORS:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as folder:
                journal = Path(folder) / 'state.transaction.json'
                journal.write_text(json.dumps({'schema': 'aegis_b14_transaction_v1',
                    'pid': 4242, 'start': 99, 'boot_id': 'boot'}))
                stream = read_race(kind)
                real_open = Path.open

                def opened(path, *args, **kwargs):
                    if str(path) == '/proc/4242/stat':
                        return stream
                    if str(path) == '/proc/sys/kernel/random/boot_id':
                        return io.StringIO('boot\n')
                    return real_open(path, *args, **kwargs)

                with mock.patch.object(gateway, 'read_root_file',
                                       return_value=journal.read_bytes()), \
                     mock.patch.object(Path, 'open', opened):
                    if kind is PermissionError:
                        with self.assertRaises(PermissionError):
                            gateway.retire_stale_transaction(journal)
                        self.assertTrue(journal.exists())
                    else:
                        gateway.retire_stale_transaction(journal)
                        self.assertFalse(journal.exists())
                        self.assertEqual(len(list(Path(folder).glob('*.failed.*'))), 1)
                stream.read.assert_called_once()

    def test_gateway_holder_disappears_during_cgroup_read(self):
        for kind in ERRORS:
            with self.subTest(kind=kind):
                stream = read_race(kind)
                with mock.patch.object(Path, 'open', return_value=stream), \
                     mock.patch.object(monitor, 'actor_module') as actor:
                    call = lambda: monitor._authenticated_gateway_transaction_holder(
                        NS(), [['1:', 'FLOCK', 'ADVISORY', 'WRITE', '4242',
                                '00:00:1', '0', 'EOF']], time.monotonic() + 10)
                    if kind is PermissionError:
                        with self.assertRaises(PermissionError):
                            call()
                    else:
                        self.assertFalse(call())
                    actor.assert_not_called()  # no wait/borrow authority was granted
                stream.read.assert_called_once()

    def test_guardian_monitor_fd_stat_and_fdinfo_races(self):
        identity = (7, 11)
        named = NS(st_dev=7, st_ino=11, st_mode=stat.S_IFREG | 0o600,
                   st_uid=0, st_gid=0, st_nlink=1, st_size=0)
        for leaf in ('stat', 'fdinfo'):
            for kind in ERRORS:
                with self.subTest(leaf=leaf, kind=kind):
                    guard, assessment = mock.Mock(), mock.Mock()
                    guard.lstat.return_value = named
                    assessment.lstat.side_effect = FileNotFoundError()
                    descriptor = mock.Mock(name='descriptor')
                    descriptor.name = '9'
                    descriptor.stat.side_effect = vanished(kind) if leaf == 'stat' else None
                    descriptor.stat.return_value = named
                    stream = read_race(kind)
                    with mock.patch.object(guardian, 'GUARD_LOCK', guard), \
                         mock.patch.object(guardian, 'ASSESSMENT_LOCK', assessment), \
                         mock.patch.object(Path, 'iterdir', return_value=iter([descriptor])), \
                         mock.patch.object(guardian, '_stopped_bounded_read',
                                           side_effect=lambda *_: stream.read()), \
                         mock.patch.object(guardian, '_exclusive_flock_fdinfo') as proof:
                        call = lambda: guardian._stopped_monitor_has_same_lock(
                            Path('/proc/4242'), identity,
                            ['1:', 'FLOCK', 'ADVISORY', 'WRITE', '4242',
                             '00:00:11', '0', 'EOF'], time.monotonic() + 10)
                        if kind is PermissionError:
                            with self.assertRaises(PermissionError):
                                call()
                        else:
                            self.assertFalse(call())  # no authenticated lock custody
                        proof.assert_not_called()

    def test_guardian_peer_fd_race_does_not_hide_a_later_guard_fd(self):
        for kind in ERRORS:
            with self.subTest(kind=kind):
                gone = mock.Mock()
                gone.name = '8'
                gone.stat.side_effect = vanished(kind)
                held = mock.Mock()
                held.name = '9'
                held.stat.return_value = NS(st_dev=7, st_ino=11)
                with mock.patch.object(guardian, '_pid_alive', return_value=True), \
                     mock.patch.object(Path, 'iterdir', return_value=iter([gone, held])):
                    if kind is PermissionError:
                        with self.assertRaises(PermissionError):
                            guardian._stopped_peer_guard_closed(4242, 77, (7, 11))
                    else:
                        self.assertFalse(guardian._stopped_peer_guard_closed(4242, 77, (7, 11)))
                        held.stat.assert_called_once()

    def test_guardian_monitor_second_stat_requires_kernel_exit(self):
        source = b'pinned source'
        digest = hashlib.sha256(source).hexdigest()
        facts = {'MainPID': '4242', 'ControlPID': '0', 'ActiveState': 'active',
                 'SubState': 'running', 'InvocationID': 'a' * 32,
                 'ControlGroup': '/system.slice/' + guardian.STOPPED_GUARD_UNIT,
                 'FragmentPath': str(guardian.FOREIGN_UNIT_FILE),
                 'DropInPaths': '', 'NeedDaemonReload': 'no',
                 'ExecStart': ('{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 '
                     '-I -B ' + str(guardian.FOREIGN_MONITOR_SOURCE) +
                     ' ; ignore_errors=no ; }')}
        result = NS(returncode=0, stderr=b'', stdout=''.join(
            f'{k}={v}\n' for k, v in facts.items()).encode())
        for kind in ERRORS:
            for alive in (False, True):
                with self.subTest(kind=kind, alive=alive):
                    stream = read_race(kind)
                    reads = []

                    def read(path, maximum):
                        path = str(path)
                        if path == '/proc/4242/stat':
                            reads.append(path)
                            if len(reads) == 2:
                                return stream.read()
                            return b'4242 (python3) S ' + b'0 ' * 18 + b'99 0\n'
                        return {'/proc/self/fdinfo/77': b'Pid:\t4242\n',
                            '/proc/4242/cgroup': ('0::' + facts['ControlGroup'] + '\n').encode(),
                            '/proc/4242/cmdline': b'/usr/bin/python3\0-I\0-B\0' +
                                str(guardian.FOREIGN_MONITOR_SOURCE).encode() + b'\0',
                            '/proc/4242/status': b'Uid:\t0\t0\t0\t0\n',
                            '/proc/locks': b'1: FLOCK ADVISORY WRITE 4242 00:00:11 0 EOF\n'}[path]

                    with mock.patch.object(guardian, 'record', return_value={
                            'foreign_monitor_source_sha256': digest,
                            'foreign_monitor_unit_sha256': digest}), \
                         mock.patch.object(guardian, 'regular', return_value=source), \
                         mock.patch.object(guardian.subprocess, 'run', return_value=result), \
                         mock.patch.object(guardian.os, 'pidfd_open', create=True, return_value=77), \
                         mock.patch.object(guardian.os, 'close') as close, \
                         mock.patch.object(guardian.os, 'stat', return_value=NS(st_ino=1)), \
                         mock.patch.object(guardian.os.path, 'samefile', return_value=True), \
                         mock.patch.object(guardian, '_pid_alive', side_effect=[True, alive]), \
                         mock.patch.object(guardian, '_stopped_bounded_read', side_effect=read):
                        call = lambda: guardian._stopped_monitor_owner((0, 11), time.monotonic() + 10)
                        if kind is PermissionError:
                            with self.assertRaises(PermissionError):
                                call()
                        elif alive:
                            with self.assertRaisesRegex(guardian.Refused, 'disappeared_while_alive'):
                                call()
                        else:
                            self.assertFalse(call())
                        close.assert_called_once_with(77)
                    stream.read.assert_called_once()

    def test_socket_fd_races_require_an_actual_socket_owner(self):
        path = Path('/run/aegis/actor.sock')
        table = ('header\n0: 0 0 0 0 0 123 ' + str(path) + '\n').encode()
        for module in (guardian, installer):
            for kind in ERRORS:
                for actual_owner in (False, True):
                    with self.subTest(module=module.__name__, kind=kind, owner=actual_owner), \
                         contextlib.ExitStack() as stack:
                        parent = NS(st_mode=stat.S_IFDIR | 0o700, st_uid=0, st_gid=0)
                        socket_info = NS(st_mode=stat.S_IFSOCK | 0o600, st_uid=0)
                        stack.enter_context(mock.patch.object(Path, 'stat',
                            side_effect=lambda p, **kw: parent if p == path.parent else socket_info,
                            autospec=True))
                        names = [Path('/proc/4242/fd/8')]
                        if actual_owner:
                            names.append(Path('/proc/4242/fd/9'))
                        stack.enter_context(mock.patch.object(Path, 'iterdir', return_value=iter(names)))
                        stack.enter_context(mock.patch.object(os, 'readlink',
                            side_effect=[vanished(kind), 'socket:[123]']))
                        if module is guardian:
                            stack.enter_context(mock.patch.object(module, '_passive_actor_unix_table', return_value=table))
                            call = lambda: guardian._passive_actor_socket(str(path), 4242)
                        else:
                            stack.enter_context(mock.patch.object(module, 'directory', return_value=88))
                            stack.enter_context(mock.patch.object(os, 'close'))
                            stack.enter_context(mock.patch.object(os, 'stat', return_value=socket_info))
                            stack.enter_context(mock.patch('builtins.open', return_value=io.BytesIO(table)))
                            stack.enter_context(mock.patch.object(module, 'read_unix_table', return_value=table))
                            call = lambda: installer.actor_socket_owner(path, 4242)
                        if kind is PermissionError:
                            with self.assertRaises(PermissionError):
                                call()
                        elif actual_owner:
                            call()
                        else:
                            with self.assertRaises(module.Refused):
                                call()

    def test_collector_fdinfo_read_race_never_proves_recording(self):
        for kind in ERRORS:
            with self.subTest(kind=kind):
                output = mock.MagicMock()
                output.__enter__.return_value = output
                info = NS(st_dev=7, st_ino=11, st_uid=0, st_mode=stat.S_IFREG | 0o600)
                descriptor = mock.Mock()
                descriptor.name = '8'
                descriptor.stat.return_value = info
                stream = read_race(kind)
                with mock.patch.object(fullwide, 'trusted', return_value=output), \
                     mock.patch.object(os, 'fstat', return_value=info), \
                     mock.patch.object(fullwide, 'pcap_header'), \
                     mock.patch.object(Path, 'iterdir', return_value=iter([descriptor])), \
                     mock.patch.object(Path, 'open', return_value=stream):
                    if kind is PermissionError:
                        with self.assertRaises(PermissionError):
                            fullwide.collector_output(Path('/recording.pcap'), '4242')
                    else:
                        with self.assertRaisesRegex(ValueError, 'has not opened'):
                            fullwide.collector_output(Path('/recording.pcap'), '4242')
                stream.read.assert_called_once()


if __name__ == '__main__':
    unittest.main()
