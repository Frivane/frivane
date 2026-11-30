#!/usr/bin/env python3
"""CHG-2026-11-15-SLOWHW: a slow actor operation keeps PID1 fed, finitely.

Under QEMU TCG the guardian watchdog actor was inside one recovery (its
block helper still running) when PID1 aborted it for a missed 30 s
WatchdogSec. A model of the PID1 notify semantics replaces only the clock,
the notify socket and the host effects; nothing here waits or contacts PID1.
"""
import json
import os
import select
import subprocess
import sys
from pathlib import Path
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
import aegis_auto_guardian_watchdog as watchdog

PERIOD_USEC = 30_000_000
PRIVATE = 'aegis-auto@' + 'a' * 64 + '.service'


class Pid1(object):
    """WatchdogSec / TimeoutStartSec as PID1 applies sd_notify fields.

    EXTEND_TIMEOUT_USEC is credited to the start timeout only, so a
    running actor must use the WATCHDOG_USEC override to be accepted.
    """

    def __init__(self, clock, *, ready=True, start_timeout=25.0):
        self.clock = clock
        self.timeout = PERIOD_USEC / 1e6
        self.watchdog = clock[0] + self.timeout if ready else None
        self.start = None if ready else clock[0] + start_timeout
        self.fired = []
        self.messages = []

    def check(self):
        now = self.clock[0]
        if self.watchdog is not None and now > self.watchdog:
            self.fired.append(('watchdog', now))
        if self.start is not None and now > self.start:
            self.fired.append(('start', now))

    def notify(self, value):
        self.check()
        self.messages.append(value)
        now = self.clock[0]
        fields = dict(line.split('=', 1) for line in value.split('\n'))
        if 'READY' in fields:
            self.start = None
            self.watchdog = now + self.timeout
        if 'WATCHDOG_USEC' in fields:
            self.timeout = int(fields['WATCHDOG_USEC']) / 1e6
            if self.watchdog is not None:
                self.watchdog = now + self.timeout
        if fields.get('WATCHDOG') == '1' and self.watchdog is not None:
            self.watchdog = now + self.timeout
        if 'EXTEND_TIMEOUT_USEC' in fields and self.start is not None:
            self.start = max(self.start, now + int(fields['EXTEND_TIMEOUT_USEC']) / 1e6)


class FakePoll:
    def __init__(self, events):
        self.events = list(events)

    def register(self, *_args):
        pass

    def unregister(self, *_args):
        pass

    def poll(self, _timeout):
        return [self.events.pop(0)] if self.events else []


class SlowOperation(unittest.TestCase):
    def setUp(self):
        self.clock = [100.0]
        self.environ = mock.patch.dict(os.environ, {
            'WATCHDOG_USEC': str(PERIOD_USEC), 'WATCHDOG_PID': str(os.getpid())})
        self.environ.start()
        self.addCleanup(self.environ.stop)
        for name, value in (('READY_SENT', True), ('STOP_REQUESTED', False)):
            if hasattr(watchdog, name):
                patch = mock.patch.object(watchdog, name, value)
                patch.start()
                self.addCleanup(patch.stop)

    def run_fail_closed(self, recover_seconds):
        pid1 = Pid1(self.clock)
        journal = {'phase': 'REGISTERED', 'private_unit': PRIVATE,
                   'guard_dev': 1, 'guard_ino': 2}
        peer = mock.Mock()
        peer.fileno.return_value = 10
        sent = []

        def recover(value, *_args):
            self.clock[0] += recover_seconds  # block helper, readbacks, stop
            return {**value, 'phase': 'RECOVERED', 'policy_sha256': 'a' * 64}

        with (mock.patch.object(watchdog, '_notify', side_effect=pid1.notify),
              mock.patch.object(watchdog.time, 'monotonic', side_effect=lambda: self.clock[0]),
              mock.patch.object(watchdog, '_serve_bpf_query', return_value=False),
              mock.patch.object(watchdog, '_register', return_value=(journal, 11, 12, 13, 14)),
              mock.patch.object(watchdog.select, 'poll',
                                return_value=FakePoll([(10, select.POLLIN)])),
              mock.patch.object(watchdog, '_recv', return_value={
                  'op': 'FAIL_CLOSED', 'reason': 'guardian_abort'}),
              mock.patch.object(watchdog, '_recover', side_effect=recover),
              mock.patch.object(watchdog, '_remove_guard_fd'),
              mock.patch.object(watchdog, '_archive_recovered', return_value='b' * 64),
              mock.patch.object(watchdog, '_send', side_effect=lambda _peer, value: sent.append(value)),
              mock.patch.object(watchdog.os, 'close')):
            watchdog._session(peer)
        pid1.check()
        self.assertEqual(sent[-1]['state'], 'RECOVERED')
        return pid1

    def test_slow_recovery_does_not_miss_watchdog_and_restores_period(self):
        pid1 = self.run_fail_closed(45.0)  # observed TCG: > 30 s in one inverse
        self.assertEqual(pid1.fired, [])
        self.assertEqual(pid1.timeout, PERIOD_USEC / 1e6)  # idle loop keeps one period
        self.assertIn('WATCHDOG_USEC=120000000', '\n'.join(pid1.messages))

    def test_hung_operation_is_still_aborted_after_its_finite_bound(self):
        pid1 = self.run_fail_closed(121.0)
        self.assertEqual([kind for kind, _ in pid1.fired], ['watchdog'])

    def test_startup_replay_before_ready_extends_the_start_timeout(self):
        if hasattr(watchdog, 'READY_SENT'):
            patch = mock.patch.object(watchdog, 'READY_SENT', False)
            patch.start()
            self.addCleanup(patch.stop)
        pid1 = Pid1(self.clock, ready=False, start_timeout=25.0)
        pending = {'schema': 'aegis_auto_watchdog_pending_v1', 'private_unit': PRIVATE,
                   'boot_id': 'boot-a', 'phase': 'LATCHED'}
        journal = mock.Mock()
        journal.exists.return_value = True
        journal.is_symlink.return_value = False

        def slow(_journal):
            self.clock[0] += 40.0  # fresh block, guardian stop, private stop
        with (mock.patch.object(watchdog, '_notify', side_effect=pid1.notify),
              mock.patch.object(watchdog, 'JOURNAL', journal),
              mock.patch.object(watchdog, '_inherited_guard_fd', return_value=None),
              mock.patch.object(watchdog, '_read_root',
                                return_value=json.dumps(pending).encode()),
              mock.patch.object(watchdog, '_boot', return_value='boot-a'),
              mock.patch.object(watchdog, '_recover_without_original_ofd', side_effect=slow),
              mock.patch.object(watchdog, '_archive_recovered')):
            watchdog._startup_replay()
        pid1.notify('READY=1')
        self.assertEqual(pid1.fired, [])
        self.assertFalse(any('WATCHDOG_USEC' in m for m in pid1.messages[:-1]))

    def test_unknown_period_keeps_the_previous_single_period(self):
        for environ in ({}, {'WATCHDOG_USEC': 'x'}, {'WATCHDOG_USEC': '0'},
                        {'WATCHDOG_USEC': str(PERIOD_USEC), 'WATCHDOG_PID': '1'}):
            with self.subTest(environ=environ), mock.patch.dict(os.environ, environ, clear=True):
                messages = []
                with mock.patch.object(watchdog, '_notify', side_effect=messages.append):
                    with watchdog._bounded_operation():
                        pass
                self.assertEqual(messages, [])

    def test_nested_operations_grant_and_restore_once(self):
        messages = []
        with mock.patch.object(watchdog, '_notify', side_effect=messages.append):
            with watchdog._bounded_operation():
                with watchdog._bounded_operation():
                    pass
            with self.assertRaises(KeyboardInterrupt):
                with watchdog._bounded_operation():
                    raise KeyboardInterrupt
        self.assertEqual(messages, [
            'WATCHDOG=1\nWATCHDOG_USEC=120000000\nEXTEND_TIMEOUT_USEC=120000000',
            'WATCHDOG_USEC=30000000\nWATCHDOG=1'] * 2)

    def test_budget_is_four_periods_capped_at_300_seconds(self):
        for period, expected in ((10_000_000, 40_000_000), (30_000_000, 120_000_000),
                                 (75_000_000, 300_000_000), (90_000_000, 300_000_000)):
            self.assertEqual(watchdog._operation_usec(period), expected)


class ReplyBound(unittest.TestCase):
    def show(self, stdout, returncode=0, stderr=b''):
        return subprocess.CompletedProcess([], returncode, stdout, stderr)

    def test_period_parser_is_strict_finite_and_rounds_up(self):
        for raw, value in ((b'WatchdogUSec=30s\n', 30_000_000),
                           (b'WatchdogUSec=1min 15s\n', 75_000_000),
                           (b'WatchdogUSec=2.5ms\n', 2500),
                           (b'WatchdogUSec=1.000001s\n', 1_000_001),
                           (b'WatchdogUSec=1.5us\n', 2),
                           (b'WatchdogUSec=5min\n', 300_000_000)):
            self.assertEqual(watchdog._parse_watchdog_period(raw), value)
        for raw in (b'WatchdogUSec=0\n', b'WatchdogUSec=infinity\n', b'WatchdogUSec=30\n',
                    b'WatchdogUSec=30s', b'WatchdogUSec=30s 1min\n', b'WatchdogUSec=1s 2s\n',
                    b'WatchdogUSec=5min 1us\n', b'WatchdogUSec=30s\nWatchdogUSec=30s\n',
                    b'TimeoutStopUSec=30s\n', b'WatchdogUSec=3e1s\n', b'',
                    b'WatchdogUSec=1.0000005s\n', b'WatchdogUSec=30s\r\n'):
            with self.subTest(raw=raw), self.assertRaises((watchdog.Refused, ValueError)):
                watchdog._parse_watchdog_period(raw)

    def test_reply_bound_follows_effective_unit_or_keeps_previous(self):
        cases = ((self.show(b'WatchdogUSec=30s\n'), 130.0),
                 (self.show(b'WatchdogUSec=1min 15s\n'), 310.0),
                 (self.show(b'WatchdogUSec=30s\n', 1), 5.0),
                 (self.show(b'WatchdogUSec=30s\n', 0, b'warning\n'), 5.0),
                 (self.show(b'WatchdogUSec=infinity\n'), 5.0),
                 (subprocess.TimeoutExpired('systemctl', 5), 5.0),
                 (OSError('absent'), 5.0))
        for reply, expected in cases:
            with self.subTest(reply=reply), mock.patch.object(
                    watchdog.subprocess, 'run', side_effect=[reply]) as run:
                self.assertEqual(watchdog._actor_reply_seconds(5.0), expected)
                argv = run.call_args.args[0]
                self.assertEqual(argv, ['/usr/bin/systemctl', 'show',
                                        'aegis-auto-guardian-watchdog.service',
                                        '-p', 'WatchdogUSec', '--no-pager'])
                self.assertEqual(run.call_args.kwargs['timeout'], 5)

    def socket_timeouts(self, action, order=None):
        """Record the client socket bound; stop at connect, before any effect."""
        timeouts = []

        class Stop(Exception):
            pass

        class Socket:
            def __init__(self, *_args):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def settimeout(self, value):
                timeouts.append(value)

            def connect(self, _path):
                if order is not None:
                    order.append('connect')
                raise Stop()

            def close(self):
                pass

        authority = mock.Mock()
        authority.lstat.return_value = os.stat_result((0o140600, 1, 1, 1, 0, 0, 0, 0, 0, 0))
        show = self.show(b'WatchdogUSec=30s\n')
        with (mock.patch.object(watchdog.socket, 'socket', Socket),
              mock.patch.object(watchdog, 'AUTHORITY', authority),
              mock.patch.object(watchdog, '_own_source'),
              mock.patch.object(watchdog.subprocess, 'run', return_value=show),
              self.assertRaises(Stop)):
            action()
        return timeouts

    def test_guardian_arm_waits_for_the_actor_bounded_operation(self):
        stage = os.stat_result((0o040700, 1, 1, 1, 0, 0, 0, 0, 0, 0))
        client = watchdog.WatchdogClient()
        with (mock.patch.object(watchdog, '_guard_identity', return_value=(1, 2)),
              mock.patch.object(watchdog.os, 'fstat', return_value=stage),
              mock.patch.object(watchdog, '_pidfd_pid', return_value=4242),
              mock.patch.object(watchdog, '_alive', return_value=True),
              mock.patch.object(watchdog.os, 'dup', return_value=99),
              mock.patch.object(watchdog.os, 'close')):
            timeouts = self.socket_timeouts(lambda: client.arm(
                guard_fd=3, worker_pidfd=4, stage_fd=5, private_unit=PRIVATE))
        self.assertEqual(timeouts, [130.0])

    def test_armed_socket_keeps_the_derived_bound_for_every_later_reply(self):
        """ad4: the guardian's _recv (watchdog line 1277 in lab v4) timed out
        on the armed authority socket during BIND seal, not only at REGISTER.
        The bound set in arm must cover every later reply on that socket."""
        import hashlib
        import struct
        stage = os.stat_result((0o040700, 21, 20, 1, 0, 0, 0, 0, 0, 0))
        armed = {'state': 'ARMED', 'boot_id': 'boot-a', 'private_unit': PRIVATE,
                 'guardian_pid': os.getpid(), 'worker_pid': 4242, 'guard_dev': 1,
                 'guard_ino': 2, 'stage_dev': 20, 'stage_ino': 21,
                 'journal_sha256': hashlib.sha256(b'journal').hexdigest(),
                 'held_guard_ofd': True, 'held_pidfds': 2, 'held_stage_fd': True}
        replies = [armed, {'state': 'LIVE', 'phase': 'REGISTERED'},
                   {'state': 'LIVE', 'phase': 'LATCHED'}]
        seen = {'set': [], 'recv': []}

        class Authority:
            current = None

            def __init__(self, *_args):
                pass

            def settimeout(self, value):
                seen['set'].append(value)
                Authority.current = value

            def connect(self, _path):
                pass

            def getsockopt(self, _level, _option, size):
                return struct.pack('3i', 4242, 0, 0) if size == 12 else struct.pack('i', 77)

            def sendmsg(self, buffers, _ancillary):
                return len(buffers[0])

            def send(self, raw):
                return len(raw)

            def recvmsg(self, _size):
                seen['recv'].append(Authority.current)
                return json.dumps(replies.pop(0)).encode(), [], 0, None

            def close(self):
                pass

        proc = mock.Mock()
        proc.read_text.return_value = '0::/system.slice/aegis-auto-guardian-watchdog.service\n'
        authority = mock.Mock()
        authority.lstat.return_value = os.stat_result((0o140600, 1, 1, 1, 0, 0, 0, 0, 0, 0))
        real_path = watchdog.Path
        client = watchdog.WatchdogClient()
        with (mock.patch.object(watchdog.socket, 'socket', Authority),
              mock.patch.object(watchdog, 'AUTHORITY', authority),
              mock.patch.object(watchdog, 'Path', side_effect=lambda value: proc
                                if str(value).startswith('/proc/') else real_path(value)),
              mock.patch.object(watchdog, '_own_source'),
              mock.patch.object(watchdog, '_guard_identity', return_value=(1, 2)),
              mock.patch.object(watchdog.os, 'fstat', return_value=stage),
              mock.patch.object(watchdog, '_pidfd_pid', return_value=4242),
              mock.patch.object(watchdog, '_alive', return_value=True),
              mock.patch.object(watchdog, '_boot', return_value='boot-a'),
              mock.patch.object(watchdog, '_read_root', return_value=b'journal'),
              mock.patch.object(watchdog.os, 'dup', return_value=99),
              mock.patch.object(watchdog.os, 'close'),
              mock.patch.object(watchdog.socket, 'SO_PEERCRED', 17, create=True),
              mock.patch.object(watchdog.select, 'poll', return_value=FakePoll([])),
              mock.patch.object(watchdog.subprocess, 'run',
                                return_value=self.show(b'WatchdogUSec=30s\n'))):
            self.assertEqual(client.arm(guard_fd=3, worker_pidfd=4, stage_fd=5,
                                        private_unit=PRIVATE), armed)
            client.revalidate()
            client.revalidate()
        self.assertEqual(seen['set'], [130.0])
        self.assertEqual(seen['recv'], [130.0, 130.0, 130.0])

    def test_bpf_read_takes_pid1_facts_before_connect_and_derives_its_reply(self):
        order = []
        facts = {'MainPID': '4242', 'ActiveState': 'active'}
        with mock.patch.object(watchdog, '_unit_facts',
                               side_effect=lambda *_a, **_k: order.append('facts') or facts):
            timeouts = self.socket_timeouts(
                lambda: watchdog.privileged_bpf_query(['aegis-tun0']), order)
        self.assertEqual(timeouts, [130.0])
        self.assertEqual(order, ['facts', 'connect'])


if __name__ == '__main__':
    unittest.main()
