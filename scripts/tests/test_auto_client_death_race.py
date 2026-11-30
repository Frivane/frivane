"""A killed client and the monitor's assessment (guests, 25 Nov, full-wide).

A SIGKILL of the client during an assessment left a sticky drift that only a
purge ends. Two reads disagreed although every change was our own client's
death: the TUN was still listed while its dead owner held no descriptor, and
the unit's cgroup came back with the automatic restart between two reads.
"""
import contextlib
from pathlib import Path
import sys
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/lib'))
import aegis_auto_foreign_monitor as p  # noqa: E402

OWNER = 'capture interface owner'
LO, TUN = (1, 'lo'), (9, 'aegis-tun0')


class Clock:
    def __init__(self):
        self.now, self.sleeps = 100.0, []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


class DeadClientTun(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        # Seconds from the start at which the kernel drops the TUN; None: never.
        self.gone_after = 0.1

    def listed(self, _name='aegis-tun0'):
        gone = self.gone_after is not None and self.clock.now - 100.0 >= self.gone_after
        return None if gone else TUN[0]

    def assess(self, failures, stop=None, replacement=None):
        """One stable_assessment; failures are the results of each policy pass."""
        self.passes = []
        later = list(failures)

        def policy(*_args, **_kwargs):
            self.passes.append(self.clock.now)
            failure = later.pop(0)
            if failure is not None:
                raise failure
            return {'proof': True}

        def links():
            rows = {LO} | ({TUN} if self.listed() else set())
            return frozenset(rows if replacement is None or self.listed() else rows | {replacement})

        with mock.patch.object(p, 'time', types.SimpleNamespace(
                monotonic=self.clock.monotonic, sleep=self.clock.sleep, monotonic_ns=lambda: 1)), \
             mock.patch.object(p._foreign_policy, 'interface_index', self.listed), \
             mock.patch.object(p, 'guard_lock', side_effect=lambda **_k: contextlib.nullcontext()), \
             mock.patch.object(p, 'state', return_value=(b'', {'armed': '1', 'uplink': 'eth0'})), \
             mock.patch.object(p, 'assessment_options', return_value={}), \
             mock.patch.object(p, 'get_generation', return_value=5), \
             mock.patch.object(p, 'assess_foreign_policy', side_effect=policy), \
             mock.patch.object(p, 'cgroup_members', return_value=set()), \
             mock.patch.object(p, '_ruleset_capture', side_effect=lambda: contextlib.nullcontext({})), \
             mock.patch.object(p, '_refresh_baseline'), \
             mock.patch.object(p, '_device_stop_pending', return_value=False), \
             mock.patch.object(p, '_start_inflight', return_value=None), \
             mock.patch.object(p, 'owned_tun_stop_proven', side_effect=stop) as self.stop, \
             mock.patch.object(p, 'link_identities', side_effect=links), \
             mock.patch('builtins.print'):
            try:
                return p.stable_assessment(object())
            except ValueError as error:
                return str(error)

    def test_a_tun_that_closes_after_its_dead_owner_is_assessed_again(self):
        for after in (0.0, 0.02, 0.1, 0.4):
            with self.subTest(after=after):
                self.clock, self.gone_after = Clock(), after
                if after == 0.0:
                    # Already gone when the links are read again.
                    self.gone_after = 0.02
                self.assertEqual(self.assess([p.ForeignPolicyRefused(OWNER), None]), {'proof': True})
                self.assertEqual(len(self.passes), 2)
                self.assertGreaterEqual(self.stop.call_count, 1)

    def test_a_tun_that_stays_is_still_a_foreign_owner(self):
        self.gone_after = None
        self.assertEqual(self.assess([p.ForeignPolicyRefused(OWNER)]), OWNER)
        self.assertEqual(len(self.passes), 1)
        self.assertEqual(self.stop.call_count, 0)
        self.assertLess(self.clock.now - 100.0, 0.6)

    def test_a_tun_that_goes_under_a_live_client_is_foreign(self):
        refused = p.ForeignPolicyRefused('TUN removal without a device client stop')
        self.assertEqual(self.assess([p.ForeignPolicyRefused(OWNER), None], stop=refused), str(refused))

    def test_a_replacement_link_is_foreign(self):
        self.assertEqual(self.assess([p.ForeignPolicyRefused(OWNER), None], replacement=(10, 'aegis-tun0')),
                         'unowned concurrent link mutation')

    def test_the_second_pass_is_a_complete_proof(self):
        self.assertEqual(self.assess([p.ForeignPolicyRefused(OWNER),
                                      p.ForeignPolicyRefused('non-filter foreign chain')]),
                         'non-filter foreign chain')

    def test_no_other_result_waits(self):
        self.gone_after = None
        for failure in (p.ForeignPolicyRefused('non-filter foreign chain'), ValueError(OWNER),
                        p.ForeignPolicyRefused('capture interface type')):
            with self.subTest(failure=failure):
                self.clock = Clock()
                self.assertEqual(self.assess([failure]), str(failure))
                self.assertEqual(self.clock.sleeps, [])
        self.clock = Clock()
        self.assertEqual(self.assess([None]), {'proof': True})
        self.assertEqual(self.clock.sleeps, [])


class RestartedCgroup(unittest.TestCase):
    def members(self, results, pending=True, borrow=None):
        rows, sleeps = list(results), []
        self.calls = 0

        def read():
            self.calls += 1
            row = rows.pop(0)
            if isinstance(row, Exception):
                raise row
            return row

        with mock.patch.object(p, 'cgroup_members', side_effect=read), \
             mock.patch.object(p, '_BORROW_CONTEXT', borrow), \
             mock.patch.object(p, '_device_stop_pending', return_value=pending), \
             mock.patch.object(p.time, 'sleep', side_effect=sleeps.append):
            try:
                return p._settled_cgroup_members()
            except (ValueError, RuntimeError) as error:
                return str(error)

    IDENTITY = p.ForeignPolicyRefused('client cgroup identity')

    def test_a_restart_between_two_reads_is_proved_again(self):
        for failure in (self.IDENTITY, p.CgroupTransition('client cgroup generation changed'),
                        p.ForeignPolicyRefused('client cgroup identity changed')):
            with self.subTest(failure=failure):
                self.assertEqual(self.members([failure, {'proved'}]), {'proved'})
                self.assertEqual(self.members([failure, failure, {'proved'}]), {'proved'})

    def test_a_stable_refusal_stands_after_a_bounded_number_of_reads(self):
        intruder = p.ForeignPolicyRefused('unexpected client cgroup process')
        self.assertEqual(self.members([intruder] * 9), str(intruder))
        self.assertEqual(self.calls, 3)

    def test_outside_the_death_window_one_read_decides(self):
        self.assertEqual(self.members([self.IDENTITY, {'x'}], pending=False), str(self.IDENTITY))
        self.assertEqual(self.calls, 1)
        self.assertEqual(self.members([self.IDENTITY, {'x'}], borrow={}), str(self.IDENTITY))
        self.assertEqual(self.calls, 1)

    def test_an_admitted_membership_is_not_read_twice(self):
        self.assertEqual(self.members([{'x'}]), {'x'})
        self.assertEqual(self.calls, 1)


if __name__ == '__main__':
    unittest.main()
