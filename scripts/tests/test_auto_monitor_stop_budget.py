#!/usr/bin/env python3
"""Inert explicit-removal monitor budgets; discovered by CI's test_auto*.py."""
import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    'monitor_stop_budget_coordinator', ROOT / 'scripts/lib/aegis_installer_auto_v2.py')
AUTO = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUTO)
MONITOR = 'aegis-foreign-policy-monitor.service'


class MonitorStopBudget(unittest.TestCase):
    def test_finite_systemd_timespans(self):
        for value, expected in (
                ('2min 40s', 170), ('160s', 170), ('1h', None),
                ('30s 1us', 41), ('1min 2.000001s', 73),
                ('0', 30), ('1ms 1us', 30), ('0.000001ms', 30)):
            with self.subTest(value=value):
                raw = ('TimeoutStopUSec=' + value + '\n').encode()
                if expected is None:
                    with self.assertRaises(ValueError):
                        AUTO._parse_monitor_stop_budget(raw)
                else:
                    self.assertEqual(AUTO._parse_monitor_stop_budget(raw), expected)

    def test_cap_is_inclusive_and_excess_is_not_clamped(self):
        self.assertEqual(AUTO._parse_monitor_stop_budget(b'TimeoutStopUSec=4min 50s\n'), 300)
        for value in ('4min 50s 1us', '291s', '999999999h'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                AUTO._parse_monitor_stop_budget(('TimeoutStopUSec=' + value + '\n').encode())

    def test_malformed_properties_are_refused(self):
        for raw in (b'', b'TimeoutStopUSec=160s', b'TimeoutStopUSec=\n',
                    b'TimeoutStopUSec=160s\n\n', b'TimeoutStartUSec=160s\n',
                    b'TimeoutStopUSec=1s\nTimeoutStopUSec=1s\n',
                    b'TimeoutStopUSec=1s\nOther=1s\n', b'\xff\n', b'x' * 1025):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                AUTO._parse_monitor_stop_budget(raw)

    def test_malformed_timespans_are_refused(self):
        for value in ('infinity', '-1s', 'nan', '1e2s', '160', ' 160s', '160s ',
                      '1s 1min', '1s 2s', '1s\t1ms', '1d', '1.0000001s',
                      '1000000000s', '1s;id', '1µs'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                AUTO._parse_monitor_stop_budget(('TimeoutStopUSec=' + value + '\n').encode())

    def test_effective_timer_query_is_bounded_and_uses_system_locale(self):
        with mock.patch.object(AUTO, 'call_output', return_value=b'TimeoutStopUSec=2min 40s\n') as call:
            self.assertEqual(AUTO._monitor_stop_budget(), 170)
        call.assert_called_once_with(
            ['/usr/bin/systemctl', 'show', MONITOR, '-p', 'TimeoutStopUSec', '--no-pager'],
            maximum=1024, timeout=5,
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C', 'LC_ALL': 'C'})

    def test_command_errors_keep_old_thirty_seconds(self):
        for error in (AUTO.Refused(), OSError('unavailable'),
                      subprocess.TimeoutExpired('systemctl', 5), subprocess.SubprocessError()):
            with self.subTest(error=type(error).__name__), \
                    mock.patch.object(AUTO, 'call_output', side_effect=error):
                self.assertEqual(AUTO._monitor_stop_budget(), 30)

    def test_parse_errors_keep_old_thirty_seconds(self):
        for raw in (b'TimeoutStopUSec=infinity\n', b'bad', b'TimeoutStopUSec=291s\n', b'\xff\n'):
            with self.subTest(raw=raw), mock.patch.object(AUTO, 'call_output', return_value=raw):
                self.assertEqual(AUTO._monitor_stop_budget(), 30)

    def recovery(self, duration, *, active=b'active\n', timer=b'TimeoutStopUSec=2min 40s\n',
                 stop_status=0):
        """Run real recovery + call_output deadline logic against a virtual child/clock."""
        clock = [1000.0]
        stopped = []
        effects = []
        process = mock.Mock()
        process.stdout.fileno.return_value = 42
        status = [None]
        process.poll.side_effect = lambda: status[0]

        def wait(**_kwargs):
            status[0] = stop_status
            return stop_status

        process.wait.side_effect = wait

        def select(read, write, errors, remaining):
            self.assertEqual(read, [42])
            if duration >= remaining:
                clock[0] += remaining
                return [], [], []
            clock[0] += duration
            return [42], [], []

        real_call = AUTO.call_output

        def call(argv, **kwargs):
            if argv[:2] == ['/usr/bin/systemctl', 'show']:
                return active if 'ActiveState' in argv else timer
            if argv[:2] == ['/usr/bin/systemctl', 'stop']:
                stopped.append(kwargs['timeout'])
                effects.append('stop')
                result = real_call(argv, **kwargs)
                effects.append('stopped')
                return result
            if list(argv[-2:]) == ['recover', 'removal']:
                effects.append('recover')
                return b''
            self.fail('unexpected command: ' + repr(argv))

        with mock.patch.object(AUTO.Path, 'is_file', return_value=True), \
                mock.patch.object(AUTO.Path, 'is_symlink', return_value=False), \
                mock.patch.object(AUTO, '_path_present', return_value=False), \
                mock.patch.object(AUTO, '_nft_tables', return_value=''), \
                mock.patch.object(AUTO, 'call_output', side_effect=call), \
                mock.patch.object(AUTO.subprocess, 'Popen', return_value=process), \
                mock.patch.object(AUTO.time, 'monotonic', side_effect=lambda: clock[0]), \
                mock.patch.object(AUTO.select, 'select', side_effect=select), \
                mock.patch.object(AUTO.os, 'read', return_value=b''):
            try:
                AUTO._recover_explicit_guard()
                refused = False
            except AUTO.Refused:
                refused = True
        return refused, stopped, effects, process

    def test_slow_stop_finishes_before_guard_recovery(self):
        for seconds in (35, 41, 45):
            with self.subTest(seconds=seconds):
                refused, budgets, effects, process = self.recovery(seconds)
                self.assertFalse(refused)
                self.assertEqual(budgets, [170])
                self.assertEqual(effects, ['stop', 'stopped', 'recover'])
                process.kill.assert_not_called()

    def test_effective_dropin_timer_controls_stop_not_template(self):
        refused, budgets, _, _ = self.recovery(180, timer=b'TimeoutStopUSec=4min\n')
        self.assertFalse(refused)
        self.assertEqual(budgets, [250])

    def test_infinite_stop_refuses_without_guard_recovery_or_retry(self):
        refused, budgets, effects, process = self.recovery(float('inf'))
        self.assertTrue(refused)
        self.assertEqual(budgets, [170])
        self.assertEqual(effects, ['stop'])
        process.kill.assert_called_once_with()

    def test_cap_remains_a_finite_call_output_deadline(self):
        for seconds, expected in ((299, False), (300, True), (float('inf'), True)):
            with self.subTest(seconds=seconds):
                refused, budgets, effects, _ = self.recovery(
                    seconds, timer=b'TimeoutStopUSec=4min 50s\n')
                self.assertEqual(refused, expected)
                self.assertEqual(budgets, [300])
                self.assertEqual('recover' in effects, not expected)

    def test_nonzero_stop_refuses_without_guard_recovery(self):
        refused, _, effects, _ = self.recovery(1, stop_status=1)
        self.assertTrue(refused)
        self.assertEqual(effects, ['stop'])

    def test_fallback_is_real_stop_deadline_not_permission_to_recover(self):
        for seconds, expected in ((29, False), (35, True), (float('inf'), True)):
            with self.subTest(seconds=seconds):
                refused, budgets, effects, _ = self.recovery(seconds, timer=b'bad')
                self.assertEqual(refused, expected)
                self.assertEqual(budgets, [30])
                self.assertEqual('recover' in effects, not expected)

    def test_inactive_monitor_is_not_queried_or_stopped(self):
        for state in (b'inactive\n', b'failed\n', b''):
            with self.subTest(state=state):
                with mock.patch.object(AUTO, '_monitor_stop_budget') as query:
                    refused, budgets, effects, _ = self.recovery(float('inf'), active=state)
                query.assert_not_called()
                self.assertFalse(refused)
                self.assertEqual(budgets, [])
                self.assertEqual(effects, ['recover'])

    def test_activating_monitor_still_requires_successful_stop(self):
        refused, budgets, effects, _ = self.recovery(45, active=b'activating\n')
        self.assertFalse(refused)
        self.assertEqual(budgets, [170])
        self.assertEqual(effects, ['stop', 'stopped', 'recover'])


if __name__ == '__main__':
    unittest.main()
