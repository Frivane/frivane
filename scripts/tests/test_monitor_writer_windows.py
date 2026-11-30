#!/usr/bin/env python3
"""Характеризация отложенной оценки при двух блокировках установщика."""
import contextlib
import fcntl
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

import test_monitor_state_probes as probes

monitor = probes.monitor


class WriterWindowTests(unittest.TestCase):
    held_lock = probes.StateProbes.held_lock

    def window_assessment(self, phase, persistent):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path, held, contender, original = self.held_lock(directory)
            clock = [0.0]
            foreign = [False]
            reads = []
            trusted = SimpleNamespace(st_dev=original.st_dev, st_ino=original.st_ino,
                                      st_mode=original.st_mode, st_uid=0, st_nlink=1)
            lock = SimpleNamespace(lstat=lambda: trusted)

            def advance(_):
                clock[0] += 1
                foreign[0] = True
                if clock[0] == 2:
                    if not persistent:
                        foreign[0] = False
                    fcntl.flock(held, fcntl.LOCK_UN)

            @contextlib.contextmanager
            def serialized(**kwargs):
                self.assertEqual(kwargs, {'reserve_assessment': True})
                monitor._wait_ordinary_v1_writer(contender, original)
                yield contender

            def assess(*args, **kwargs):
                reads.append((phase, clock[0], foreign[0]))
                self.assertTrue(kwargs['require_guard'])
                if foreign[0]:
                    return monitor._foreign_policy.assess_rules(
                        probes.foreign_nat_rules(), {'ip': b'', 'ip6': b''}, [b'', b''])
                return 'fresh-proof'

            with contextlib.ExitStack() as stack:
                for name, value in (
                    ('LOCK', lock), ('guard_lock', serialized),
                    ('_ordinary_v1_without_auto_lease', lambda: False),
                    ('_ordinary_v1_writer_alive', lambda: True),
                    ('state', lambda: (b'', {'armed': '1', 'uplink': 'eth0'})),
                    ('get_generation', lambda _: 7),
                    ('link_identities', lambda: frozenset()),
                    ('assessment_options', lambda _: {}),
                    ('assess_foreign_policy', assess),
                    ('cgroup_members', lambda: frozenset()),
                    ('_stale_capture_receipt', lambda _: False),
                    ('_refresh_baseline', lambda *args: None),
                    ('_device_stop_reset', lambda: None),
                ):
                    stack.enter_context(mock.patch.object(monitor, name, value))
                stack.enter_context(mock.patch.object(monitor.time, 'monotonic', side_effect=lambda: clock[0]))
                stack.enter_context(mock.patch.object(monitor.time, 'monotonic_ns', side_effect=lambda: int(clock[0] * 10**9)))
                stack.enter_context(mock.patch.object(monitor.time, 'sleep', side_effect=advance))
                if persistent:
                    with self.assertRaisesRegex(monitor.ForeignPolicyRefused, 'non-filter foreign chain'):
                        monitor.stable_assessment(1)
                else:
                    self.assertEqual(monitor.stable_assessment(1), 'fresh-proof')
            self.assertEqual(reads, [(phase, 2.0, persistent)])

    def test_persistent_foreign_change_is_refused_after_each_window(self):
        for phase in ('retained', 'candidate'):
            with self.subTest(phase=phase):
                self.window_assessment(phase, persistent=True)

    def test_change_removed_before_fresh_snapshot_is_not_observed(self):
        for phase in ('retained', 'candidate'):
            with self.subTest(phase=phase):
                self.window_assessment(phase, persistent=False)

    def test_pid1_read_can_finish_after_nominal_writer_deadline(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path, _, contender, original = self.held_lock(directory)
            clock = [0.0]

            def delayed_identity():
                clock[0] += 30.0
                return True

            with mock.patch.object(monitor, 'LOCK', path), \
                 mock.patch.object(monitor, '_ordinary_v1_without_auto_lease', return_value=False), \
                 mock.patch.object(monitor, '_ordinary_v1_writer_alive', side_effect=delayed_identity), \
                 mock.patch.object(monitor.time, 'monotonic', side_effect=lambda: clock[0]), \
                 mock.patch.object(monitor.time, 'sleep', side_effect=lambda delay: clock.__setitem__(0, clock[0] + delay)):
                with self.assertRaisesRegex(ValueError, 'unrecognized or timed-out'):
                    monitor._wait_ordinary_v1_writer(contender, original)
            self.assertAlmostEqual(clock[0], 120.08)


if __name__ == '__main__':
    unittest.main(verbosity=2)
