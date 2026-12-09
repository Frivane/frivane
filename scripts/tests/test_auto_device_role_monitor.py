#!/usr/bin/env python3
"""B1: the explicit device role (guard v2 without AUTO lease) is a supported
monitor role; its units do not spin; AUTO records keep the AUTO path."""
import os
from pathlib import Path
import re
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/lib'))
sys.path.insert(0, str(ROOT / 'scripts/tests'))
import aegis_auto_foreign_monitor as p
from test_auto_guard_policy import STATE as V2_STATE

V1_MARK = b'schema=aegis_device_guard_v1'


class DeviceRole(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.state = self.dir / 'device-guard.conf'
        self.state.write_bytes(V2_STATE)
        patches = (mock.patch.object(p, 'STATE', self.state),
                   mock.patch.object(p, 'trusted_read', lambda path, *a: Path(path).read_bytes()))
        for item in patches:
            item.start(); self.addCleanup(item.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_v2_without_auto_records_is_the_device_role(self):
        self.assertFalse(p._ordinary_v1_without_auto_lease())
        self.assertTrue(p._ordinary_without_auto_lease())

    def test_any_auto_record_keeps_the_auto_path(self):
        for name in (*p.AUTO_LEASE_RECORDS, 'auto-guardian-install-passive-' + 'a' * 24 + '.json'):
            with self.subTest(name=name):
                (self.dir / name).write_bytes(b'{}')
                try:
                    self.assertFalse(p._ordinary_without_auto_lease())
                finally:
                    (self.dir / name).unlink()
        self.assertTrue(p._ordinary_without_auto_lease())

    def test_an_absent_guard_state_is_not_the_device_role(self):
        # CI dependency-security run 42412221170: without the state file the
        # detector raised, so monitor_stop revoked a true AUTO rotation proof
        # and a held lock never reached the AUTO borrow path. Absent state
        # means the AUTO path, whose own lease checks still refuse.
        self.state.unlink()
        self.assertFalse(p._ordinary_without_auto_lease())
        with mock.patch.object(p, 'STATE', self.dir / 'absent' / 'device-guard.conf'):
            self.assertFalse(p._ordinary_without_auto_lease())
        # Any other read failure still raises (fail-closed callers).
        self.state.mkdir()
        with self.assertRaises(OSError):
            p._ordinary_without_auto_lease()

    def test_unknown_schema_or_manager_is_not_a_device_role(self):
        self.state.write_bytes(V2_STATE.replace(b'aegis_device_guard_v2', b'aegis_device_guard_v9'))
        self.assertFalse(p._ordinary_without_auto_lease())
        for raw in (V2_STATE.replace(b'systemd-networkd.service', b'evil.service'),
                    V2_STATE.replace(b'systemd-networkd.service', b'networking.service'),
                    b'schema=aegis_device_guard_v2\narmed=1\n'):
            self.state.write_bytes(raw)
            self.assertFalse(p._ordinary_without_auto_lease())

    def test_device_role_writers_include_the_manager_hooks_and_dhcp_refresh(self):
        with mock.patch.object(p, 'state', return_value=(V2_STATE, {'manager': 'systemd-networkd.service'})):
            writers = p._ordinary_writers()
        self.assertIn(('systemd-networkd.service', ('bind-manager', 'manager-ready'), ('ControlPID',)), writers)
        self.assertIn(('aegis-device-dhcp-refresh.service', ('refresh-manager-lease-service',),
                       ('MainPID', 'ControlPID')), writers)
        self.assertIn(('aegis-client.service', ('bind', 'capture-bind-legacy', 'block'), ('ControlPID',)), writers)
        self.assertIn(('aegis-device-guard-block.service', ('block', 'preflight', 'prepare-nm-policy'),
                       ('MainPID', 'ControlPID')), writers)

    def test_activation_failure_block_is_admitted_only_as_that_oneshot(self):
        unit = 'aegis-device-guard-block.service'
        proc = self._fake_proc(6100, [b'/bin/bash', p.HELPER.encode(), b'block'], unit)
        self.assertTrue(self._writers_alive(proc, {(unit, 'MainPID'): (6100, 'activating')}))
        import shutil
        shutil.rmtree(proc)
        # The installer shell has the same argv and is not this unit.
        proc = self._fake_proc(6101, [b'/bin/bash', p.HELPER.encode(), b'block'], 'user.slice/session.scope')
        self.assertFalse(self._writers_alive(proc, {(unit, 'MainPID'): (6101, 'activating')}))
        shutil.rmtree(proc)
        proc = self._fake_proc(6102, [b'/bin/bash', p.HELPER.encode(), b'block'], unit)
        self.assertFalse(self._writers_alive(proc, {(unit, 'MainPID'): (6102, 'active')}))

    def test_notify_execstartpost_holds_the_guard_lock_as_an_admitted_writer(self):
        # Type=notify runs ExecStartPost only after ActiveState is already
        # active. capture-bind-legacy and manager-ready hold the guard lock
        # as that unit's ControlPID. Skipping the active state makes the
        # monitor treat the hook as an unknown holder and publish a sticky
        # drift that stops the client.
        proc = self.dir / 'proc'
        pid = proc / '4242'
        (pid / 'ns').mkdir(parents=True)
        (proc / '1' / 'ns').mkdir(parents=True)
        net = pid / 'ns' / 'net'
        net.write_bytes(b'')
        os.link(net, proc / '1' / 'ns' / 'net')
        helper = b'/bin/bash\0' + p.HELPER.encode() + b'\0capture-bind-legacy\0'
        (pid / 'cmdline').write_bytes(helper)
        (pid / 'cgroup').write_text('0::/system.slice/aegis-client.service\n')
        (pid / 'status').write_text('Name:\tbash\nUid:\t0\t0\t0\t0\n')

        def show(*args):
            unit, key = args[2], args[4]
            if unit == 'aegis-client.service' and key == 'ControlPID':
                return (b'ControlPID=4242\n'
                        b'ControlGroup=/system.slice/aegis-client.service\n'
                        b'ActiveState=active\n')
            return b'%s=0\nControlGroup=\nActiveState=inactive\n' % key.encode()

        with mock.patch.object(p, 'PROC', proc), mock.patch.object(p, 'run', show):
            self.assertTrue(p._ordinary_v1_writer_alive())
            (pid / 'cmdline').write_bytes(b'/usr/local/bin/aegis-client\0--config\0x\0')
            self.assertFalse(p._ordinary_v1_writer_alive())

    def _stop_window(self, *, tun=False, client='deactivating', receipt=True, now=100.0,
                     failure=None, invocation='a' * 32, proof_failure=None, succeed=False,
                     cgroup=None, generations=None, nametoindex=None, nameindex=None,
                     unit=None):
        """Drive the real stable_assessment loop. The normal policy read raises
        `failure` (or succeeds); the stop-window proof raises `proof_failure`.
        `nametoindex`/`nameindex` replace the kernel's view for the monitor's own
        aegis-tun0 probe (default: the CPython 3.12 form, TUN listed iff `tun`)."""
        import contextlib
        if receipt:
            (self.dir / 'device-guard.conf.capture-binding').write_bytes(b'{}')
        failure = failure or p._foreign_policy.CaptureInterfaceVanished(
            'capture numeric binding lost its live interface')
        def ifindex(name):
            if tun:
                return 7
            raise OSError('no interface with this name')
        listed = [(1, 'lo'), (7, 'aegis-tun0')] if tun else [(1, 'lo')]
        ifindex = nametoindex or ifindex
        enumerate_kwargs = ({'side_effect': nameindex} if isinstance(nameindex, BaseException)
                            else {'return_value': listed if nameindex is None else nameindex})
        def policy(*_a, stale_capture_ok=False, **_k):
            if succeed:
                return {'foreign_projection_sha256': 'f' * 64}
            if stale_capture_ok:
                if proof_failure is not None:
                    raise proof_failure
                return {'foreign_projection_sha256': 'e' * 64}
            raise failure
        fields = [('ActiveState', client), ('InvocationID', invocation)]
        if unit:
            fields.extend(unit.items())
        show = lambda *a, _body=''.join('%s=%s\n' % pair for pair in fields): _body.encode()
        with mock.patch.object(p.socket, 'if_nametoindex', ifindex), \
             mock.patch.object(p.socket, 'if_nameindex', **enumerate_kwargs), \
             mock.patch.object(p, 'run', show), \
             mock.patch.object(p.time, 'monotonic', lambda: now), \
             mock.patch.object(p, 'guard_lock', side_effect=lambda **_k: contextlib.nullcontext()), \
             mock.patch.object(p, 'state', return_value=(b'', {'armed': '1', 'uplink': 'eth0'})), \
             mock.patch.object(p, 'assessment_options', return_value={}), \
             mock.patch.object(p, 'get_generation', **({'side_effect': generations} if generations
                               else {'return_value': 5})), \
             mock.patch.object(p, 'assess_foreign_policy', side_effect=policy), \
             mock.patch.object(p, 'cgroup_members', side_effect=cgroup), \
             mock.patch.object(p, '_ruleset_capture', return_value=contextlib.nullcontext({})), \
             mock.patch.object(p, '_refresh_baseline'), \
             mock.patch.object(p, 'link_identities', return_value=frozenset({(1, 'lo')})):
            try:
                result = p.stable_assessment(object())
                return result if result is p.DEFERRED else 'proof'
            except (ValueError, OSError) as error:
                return 'refused: %s' % error

    STALE = 'refused: capture numeric binding lost its live interface'

    def test_device_client_stop_window_defers_only_after_a_full_proof(self):
        p._device_stop_reset()
        self.assertIs(self._stop_window(now=100.0), p.DEFERRED)
        self.assertIs(self._stop_window(now=129.0), p.DEFERRED)
        # Past the window the same refusal stands.
        self.assertEqual(self._stop_window(now=130.5), self.STALE)
        p._device_stop_reset()
        # CHG-2026-11-14-21: the policy turns a vanished TUN into its own
        # CaptureInterfaceVanished on every CPython (bare OSError up to 3.13,
        # OSError(ENODEV) on 3.14; see test_auto_ifindex_error_forms). A raw
        # OSError of either shape reaching the monitor is not that signal.
        for raw in (OSError('no interface with this name'), OSError(19, 'No such device')):
            self.assertEqual(self._stop_window(failure=raw), 'refused: %s' % raw)
            p._device_stop_reset()
        # The same message text from a plain refusal is not the signal either.
        self.assertEqual(self._stop_window(failure=p.ForeignPolicyRefused(
            'capture numeric binding lost its live interface')), self.STALE)
        p._device_stop_reset()
        # Any other refusal inside the window is never deferred.
        self.assertEqual(self._stop_window(failure=p.ForeignPolicyRefused('non-filter foreign chain')),
                         'refused: non-filter foreign chain')
        p._device_stop_reset()

    def test_stop_window_never_hides_a_corrupted_guard_or_foreign_rule(self):
        # The reviewer review Medium 1: the guard, capture and foreign rules are proved
        # before any deferral; only the vanished TUN liveness is excluded.
        for reason in ('kernel guard differs from trusted v2 renderer', 'non-filter foreign chain',
                       'persistent guard differs from every authenticated binding'):
            with self.subTest(reason=reason):
                p._device_stop_reset()
                self.assertEqual(self._stop_window(proof_failure=p.ForeignPolicyRefused(reason)),
                                 'refused: ' + reason)
        p._device_stop_reset()

    def test_stop_window_still_proves_client_cgroup_membership(self):
        # Review r24 Medium 2: the normal path checks client cgroup membership
        # after the policy read; the deferral must not skip it for 30 s.
        p._device_stop_reset()
        refused = p.ForeignPolicyRefused('client cgroup member outside its owners')
        self.assertEqual(self._stop_window(cgroup=refused),
                         'refused: client cgroup member outside its owners')
        p._device_stop_reset()
        calls = []
        self.assertIs(self._stop_window(cgroup=lambda: calls.append(1)), p.DEFERRED)
        self.assertEqual(calls, [1])
        p._device_stop_reset()

    def test_stop_window_netfilter_change_is_a_bounded_retry_not_a_refusal(self):
        # Review r24 Low 6: a transaction that lands during the stop-window
        # proof takes the same bounded retry as the normal path.
        p._device_stop_reset()
        # pass 1: before 5, after 5, proof read 6 -> retry; pass 2 stable at 6.
        self.assertIs(self._stop_window(generations=[5, 5, 6, 6, 6, 6]), p.DEFERRED)
        p._device_stop_reset()
        # A proof refusal under a moving generation also retries, then stands.
        self.assertEqual(self._stop_window(generations=[5, 5, 6, 6, 6, 6],
                                           proof_failure=p.ForeignPolicyRefused('non-filter foreign chain')),
                         'refused: non-filter foreign chain')
        p._device_stop_reset()
        # Generations that never settle exhaust the existing three-pass budget.
        self.assertEqual(self._stop_window(generations=list(range(5, 40))),
                         'refused: netfilter generation did not stabilize within poll budget')
        p._device_stop_reset()

    def test_stop_window_is_per_invocation_and_reset_by_a_pass(self):
        # The reviewer review Medium 2: stop -> start -> 30 s later stop.
        p._device_stop_reset()
        self.assertIs(self._stop_window(now=100.0, invocation='a' * 32), p.DEFERRED)
        self.assertEqual(self._stop_window(now=105.0, succeed=True, receipt=False), 'proof')
        self.assertIsNone(p._DEVICE_STOP_SINCE)
        self.assertIs(self._stop_window(now=200.0, invocation='b' * 32), p.DEFERRED)
        # A different invocation also starts its own window without a pass.
        p._device_stop_reset()
        self.assertIs(self._stop_window(now=300.0, invocation='c' * 32), p.DEFERRED)
        self.assertIs(self._stop_window(now=340.0, invocation='d' * 32), p.DEFERRED)
        self.assertEqual(self._stop_window(now=371.0, invocation='d' * 32), self.STALE)
        p._device_stop_reset()

    def test_stop_window_needs_a_stopping_v2_client_and_a_missing_tun(self):
        for kwargs in ({'tun': True}, {'client': 'inactive'}, {'client': 'active'},
                       {'client': 'failed'}, {'receipt': False}, {'invocation': 'not-hex'}):
            with self.subTest(**kwargs):
                p._device_stop_reset()
                self.assertEqual(self._stop_window(**kwargs), self.STALE)
                (self.dir / 'device-guard.conf.capture-binding').unlink(missing_ok=True)
        (self.dir / 'auto-guardian-install.json').write_bytes(b'{}')
        p._device_stop_reset()
        self.assertEqual(self._stop_window(), self.STALE)
        (self.dir / 'auto-guardian-install.json').unlink()
        self.state.write_bytes(b'schema=aegis_device_guard_v1\n')
        with mock.patch.object(p, '_ordinary_v1_without_auto_lease', return_value=True):
            p._device_stop_reset()
            self.assertEqual(self._stop_window(), self.STALE)
        p._device_stop_reset()

    def test_own_client_signal_death_defers_the_stale_capture(self):
        # SIGKILL is not a typed stop. systemd reports failed/signal, then
        # activating/auto-restart, and for a moment active/running with the
        # main pid already gone. That gap must not become sticky drift:
        # defer the vanished TUN, keep the re-proof, let Restart= run.
        signal = {'SubState': 'failed', 'Result': 'signal', 'ExecMainCode': 'killed',
                  'ExecMainStatus': '9', 'MainPID': '0'}
        cases = (
            {'client': 'failed', 'unit': signal},
            {'client': 'activating', 'unit': {'SubState': 'auto-restart', 'Result': 'signal',
                                              'ExecMainCode': 'killed', 'ExecMainStatus': '9',
                                              'MainPID': '0'}},
            {'client': 'active', 'unit': {'SubState': 'running', 'Result': 'signal',
                                          'ExecMainCode': 'killed', 'ExecMainStatus': '9',
                                          'MainPID': '0'}},
        )
        for kwargs in cases:
            with self.subTest(**kwargs):
                p._device_stop_reset()
                self.assertIs(self._stop_window(**kwargs), p.DEFERRED)
        p._device_stop_reset()
        # The same death does not hide a foreign rule. The re-proof must refuse it.
        self.assertEqual(self._stop_window(
            client='failed', unit=signal,
            proof_failure=p.ForeignPolicyRefused('non-filter foreign chain')),
            'refused: non-filter foreign chain')
        p._device_stop_reset()
        # A finished stop, a live owner, and a non-signal failure stay refusals.
        self.assertEqual(self._stop_window(
            client='inactive', unit={'SubState': 'dead', 'Result': 'signal', 'MainPID': '0'}),
            self.STALE)
        p._device_stop_reset()

    def test_dead_main_pid_tun_loss_is_our_client_not_a_foreign_stop(self):
        binding = Path(str(self.state) + '.client-binding')
        invocation = 'a' * 32
        binding.write_text('{"invocation": "%s"}' % invocation)
        dead = ('ActiveState=active\nSubState=running\nInvocationID=%s\n'
                'MainPID=0\nResult=signal\nExecMainCode=killed\nExecMainStatus=9\n' % invocation)
        with mock.patch.object(p, '_BORROW_CONTEXT', None), \
             mock.patch.object(p, 'run', return_value=dead.encode()):
            self.assertTrue(p.owned_tun_stop_proven())
        # Reaped-not-yet: systemd still names the pid, but it is a zombie and
        # Result has not flipped. That is the same death, not a foreign delete.
        proc = self.dir / 'proc' / '4242'
        proc.mkdir(parents=True)
        (proc / 'stat').write_text('4242 (aegis-client) Z 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1\n')
        zombie = ('ActiveState=active\nSubState=running\nInvocationID=%s\n'
                  'MainPID=4242\nResult=success\n' % invocation)
        with mock.patch.object(p, '_BORROW_CONTEXT', None), \
             mock.patch.object(p, 'PROC', self.dir / 'proc'), \
             mock.patch.object(p, 'run', return_value=zombie.encode()):
            self.assertTrue(p.owned_tun_stop_proven())

    def test_signal_death_without_a_cgroup_has_no_intruder(self):
        binding = self.dir / 'device-guard.conf.client-binding'
        binding.write_text('{"path":"system.slice/aegis-client.service"}')
        show = (b'MainPID=0\nControlPID=0\nControlGroup=\nInvocationID=' +
                b'a' * 32 + b'\nActiveState=failed\nSubState=failed\n')
        original = Path.exists

        def exists(self):
            if self.name == 'cgroup.procs':
                return False
            return original(self)

        with mock.patch.object(p, 'run', return_value=show), \
             mock.patch.object(p, '_device_stop_pending', return_value=True), \
             mock.patch.object(Path, 'exists', exists):
            self.assertEqual(p.cgroup_members(), set())
        with mock.patch.object(p, 'run', return_value=show), \
             mock.patch.object(p, '_device_stop_pending', return_value=False), \
             mock.patch.object(Path, 'exists', exists):
            with self.assertRaises(ValueError) as caught:
                p.cgroup_members()
        self.assertIn('client cgroup identity', str(caught.exception))
        moved = show.replace(b'ControlGroup=\n', b'ControlGroup=/system.slice/other.service\n')
        with mock.patch.object(p, 'run', return_value=moved), \
             mock.patch.object(p, '_device_stop_pending', return_value=True), \
             mock.patch.object(Path, 'exists', exists):
            with self.assertRaises(ValueError) as caught:
                p.cgroup_members()
        self.assertIn('client cgroup identity', str(caught.exception))

    def test_cgroup_zombie_is_not_a_live_intruder(self):
        # systemctl kill reparents the dead main pid to PID1 and leaves it in
        # the cgroup until wait. That zombie is not a foreign process.
        proc = self.dir / 'cgproc'
        zombie = proc / '50'
        live = proc / '51'
        zombie.mkdir(parents=True)
        live.mkdir()
        (zombie / 'stat').write_text('50 (aegis-client) Z 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n')
        (live / 'stat').write_text('51 (intruder) R 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n')
        with mock.patch.object(p, 'PROC', proc):
            self.assertEqual(p._live_cgroup_intruders({50}), set())
            self.assertEqual(p._live_cgroup_intruders({50, 51}), {51})
            self.assertEqual(p._live_cgroup_intruders({49}), set())

    def test_live_main_pid_tun_loss_is_still_foreign(self):
        binding = Path(str(self.state) + '.client-binding')
        invocation = 'a' * 32
        binding.write_text('{"invocation": "%s"}' % invocation)
        proc = self.dir / 'proc' / '4242'
        proc.mkdir(parents=True)
        # state R, starttime in field 22 (index 19 after the comm parenthesis).
        (proc / 'stat').write_text('4242 (aegis-client) R 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1\n')
        live = ('ActiveState=active\nSubState=running\nInvocationID=%s\n'
                'MainPID=4242\nResult=success\nExecMainCode=exited\nExecMainStatus=0\n' % invocation)
        with mock.patch.object(p, '_BORROW_CONTEXT', None), \
             mock.patch.object(p, 'PROC', self.dir / 'proc'), \
             mock.patch.object(p, 'run', return_value=live.encode()), \
             self.assertRaises(ValueError):
            p.owned_tun_stop_proven()

    def test_guard_recovery_marker_keeps_the_device_role(self):
        split = self.dir / 'device-guard.conf.auto-lease-split'
        split.write_bytes(b'capture-recovery-in-progress-v1\n')
        self.assertTrue(p._ordinary_without_auto_lease())
        for other in (b'capture-recovery-in-progress-v2\n', b'', b'x'):
            split.write_bytes(other)
            self.assertFalse(p._ordinary_without_auto_lease())
        split.write_bytes(b'capture-recovery-in-progress-v1\n')
        (self.dir / 'auto-guardian-install.json').write_bytes(b'{}')
        self.assertFalse(p._ordinary_without_auto_lease())

    def _fake_proc(self, pid, argv, unit, uid='0'):
        proc = self.dir / 'proc'
        (proc / '1' / 'ns').mkdir(parents=True, exist_ok=True)
        net = proc / '1' / 'ns' / 'net'
        if not net.exists():
            net.write_bytes(b'')
        entry = proc / str(pid)
        (entry / 'ns').mkdir(parents=True)
        os.link(net, entry / 'ns' / 'net')
        (entry / 'cmdline').write_bytes(b'\0'.join(argv) + b'\0')
        (entry / 'cgroup').write_text('0::/system.slice/' + unit + '\n')
        (entry / 'status').write_text('Name:\tbash\nUid:\t%s\t%s\t%s\t%s\n' % ((uid,) * 4))
        return proc

    def _writers_alive(self, proc, live):
        def run(*argv):
            unit, key = argv[2], argv[4]
            pid, state = live.get((unit, key), (0, 'inactive'))
            return ('%s=%d\nControlGroup=/system.slice/%s\nActiveState=%s\n'
                    % (key, pid, unit, state)).encode()
        with mock.patch.object(p, 'PROC', proc), mock.patch.object(p, 'run', run), \
             mock.patch.object(p, 'state', return_value=(V2_STATE, {'manager': 'systemd-networkd.service'})):
            return p._ordinary_v1_writer_alive()

    def test_capture_unit_is_a_device_role_guard_writer(self):
        unit = 'aegis-wide-tun-firewall.service'
        with mock.patch.object(p, 'state', return_value=(V2_STATE, {'manager': 'systemd-networkd.service'})):
            self.assertIn((unit, ('apply', 'teardown'), ('MainPID', 'ControlPID'), p.CAPTURE_HELPER),
                          p._ordinary_writers())
        for action, state in ((b'apply', 'activating'), (b'teardown', 'deactivating')):
            with self.subTest(action=action):
                proc = self._fake_proc(4000 + len(action), [b'/bin/bash', p.CAPTURE_HELPER.encode(), action], unit)
                self.assertTrue(self._writers_alive(proc, {(unit, 'MainPID'): (4000 + len(action), state)}))
                import shutil; shutil.rmtree(proc)

    def test_capture_writer_needs_exact_argv_unit_and_root(self):
        unit = 'aegis-wide-tun-firewall.service'
        cases = (([b'/bin/bash', p.CAPTURE_HELPER.encode(), b'status'], unit, '0'),
                 ([b'/bin/bash', p.HELPER.encode(), b'apply'], unit, '0'),
                 ([b'/bin/bash', b'/tmp/setup-wide-linux-redirect.sh', b'apply'], unit, '0'),
                 ([b'/bin/bash', p.CAPTURE_HELPER.encode(), b'apply'], 'other.service', '0'),
                 ([b'/bin/bash', p.CAPTURE_HELPER.encode(), b'apply'], unit, '1000'))
        for index, (argv, cgroup, uid) in enumerate(cases):
            with self.subTest(case=index):
                proc = self._fake_proc(5000 + index, argv, cgroup, uid)
                self.assertFalse(self._writers_alive(proc, {(unit, 'MainPID'): (5000 + index, 'activating')}))
                import shutil; shutil.rmtree(proc)
        proc = self._fake_proc(5100, [b'/bin/bash', p.CAPTURE_HELPER.encode(), b'apply'], unit)
        self.assertFalse(self._writers_alive(proc, {(unit, 'MainPID'): (5100, 'active')}))

    def _lock_wait(self, flock_results, alive_results):
        """Drive _wait_ordinary_v1_writer with scripted flock and writer reads."""
        lock = self.dir / 'device-guard.conf.lock'
        lock.write_bytes(b'')
        lock.chmod(0o600)
        fd = os.open(lock, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        original = os.fstat(fd)
        flocks = iter(flock_results)
        alive = iter(alive_results)

        def flock(_fd, _op):
            if next(flocks):
                return None
            raise BlockingIOError()
        named = types.SimpleNamespace(st_dev=original.st_dev, st_ino=original.st_ino,
                                      st_mode=original.st_mode, st_uid=0, st_nlink=1)
        with mock.patch.object(p.fcntl, 'flock', flock), \
             mock.patch.object(p, 'LOCK', mock.Mock(lstat=lambda: named)), \
             mock.patch.object(p.os, 'fstat', lambda _fd: named), \
             mock.patch.object(p, '_ordinary_v1_writer_alive', lambda: next(alive)), \
             mock.patch.object(p.time, 'sleep', lambda _s: None):
            p._wait_ordinary_v1_writer(fd, named)

    def test_writer_that_exits_between_lock_and_read_is_not_a_refusal(self):
        # Observed on .134 (rv1/rv2): bind-manager or manager-ready held FD9 at
        # the failed flock and had exited (lock free) by the writer read.
        self._lock_wait([False, True], [False])

    def test_next_recognized_writer_after_the_gap_keeps_waiting(self):
        self._lock_wait([False, False, True], [False, True])

    def test_unrecognized_holder_still_refuses(self):
        with self.assertRaisesRegex(p.ForeignPolicyRefused, 'unrecognized or timed-out'):
            self._lock_wait([False, False], [False, False])

    def test_device_tun_removal_needs_the_owning_invocation_gone(self):
        binding = Path(str(self.state) + '.client-binding')
        def show(active, sub, invocation='a' * 32):
            return mock.patch.object(p, 'run', return_value=(
                'ActiveState=%s\nSubState=%s\nInvocationID=%s\n' % (active, sub, invocation)).encode())
        with mock.patch.object(p, '_BORROW_CONTEXT', None):
            for state in (('deactivating', 'stop-post'), ('inactive', 'dead'), ('failed', 'failed'),
                          ('activating', 'start-pre'), ('activating', 'auto-restart')):
                with self.subTest(state=state), show(*state):
                    self.assertTrue(p.owned_tun_stop_proven())
            # Running without a grant receipt: the TUN belonged to a finished invocation.
            with show('active', 'running'):
                self.assertTrue(p.owned_tun_stop_proven())
            binding.write_text('{"invocation": "%s"}' % ('b' * 32))
            with show('active', 'running'):
                self.assertTrue(p.owned_tun_stop_proven())
            binding.write_text('{"invocation": "%s"}' % ('a' * 32))
            with show('active', 'running'), self.assertRaises(ValueError):
                p.owned_tun_stop_proven()

    def test_device_role_stop_handler_skips_the_auto_rotation_lock(self):
        with mock.patch.object(p, 'rotation_stop_authorized', side_effect=AssertionError('AUTO only')), \
             mock.patch.object(p, 'revoke') as revoke:
            p.monitor_stop()
        revoke.assert_called_once_with(leak_possible=True)

    def test_sticky_refusal_with_durable_record_returns_sticky(self):
        drift = self.dir / 'foreign-policy-drift.json'
        class Gen:
            def bind(self, *_):pass
        def revoke(**_):
            drift.write_text('{}')
        sockets = iter([mock.Mock(), mock.Mock(), mock.Mock()])
        with mock.patch.object(p, 'DRIFT', drift), \
             mock.patch.object(p.socket, 'socket', side_effect=lambda *a: next(sockets)), \
             mock.patch.object(p.socket, 'AF_NETLINK', 16, create=True), \
             mock.patch.object(p.socket, 'SOCK_NONBLOCK', 0x800, create=True), \
             mock.patch.object(p.os, 'geteuid', return_value=0), \
             mock.patch.object(p.select, 'select', return_value=([], [], [])), \
             mock.patch.object(p, 'stable_assessment', side_effect=ValueError('foreign change')), \
             mock.patch.object(p, 'shutdown_freeze', return_value=('not_shutdown', False)), \
             mock.patch.object(p, 'revoke', side_effect=revoke), \
             mock.patch.object(p, '_trace'):
            self.assertEqual(p.monitor(), 'sticky')
        drift.unlink()
        with mock.patch.object(p, 'DRIFT', drift), \
             mock.patch.object(p.socket, 'socket', side_effect=lambda *a: mock.Mock()), \
             mock.patch.object(p.socket, 'AF_NETLINK', 16, create=True), \
             mock.patch.object(p.socket, 'SOCK_NONBLOCK', 0x800, create=True), \
             mock.patch.object(p.os, 'geteuid', return_value=0), \
             mock.patch.object(p.select, 'select', return_value=([], [], [])), \
             mock.patch.object(p, 'stable_assessment', side_effect=ValueError('foreign change')), \
             mock.patch.object(p, 'shutdown_freeze', return_value=('not_shutdown', False)), \
             mock.patch.object(p, 'revoke'), mock.patch.object(p, '_trace'):
            # No durable record: PID1 must respin the monitor (status 0, not 3).
            self.assertIsNone(p.monitor())


class Units(unittest.TestCase):
    def unit(self, name):
        return (ROOT / 'packaging/systemd' / name).read_text()

    def test_watchdog_runs_only_with_an_auto_guardian(self):
        text = self.unit('aegis-auto-guardian-watchdog.service')
        self.assertIn('ConditionPathExists=/var/lib/aegis-install/client/auto-guardian-install.json\n', text)
        # AUTO restart semantics unchanged; the device role no longer starts it.
        self.assertIn('StartLimitIntervalSec=0\n', text)

    def test_monitor_ends_its_restart_loop_only_on_a_durable_sticky_record(self):
        text = self.unit('aegis-foreign-policy-monitor.service')
        # Never rate-limited: a dead monitor without a record must come back.
        self.assertIn('StartLimitIntervalSec=0\n', text)
        self.assertIn('RestartPreventExitStatus=3\n', text)
        self.assertRegex(text, r'(?m)^TimeoutStopSec=(1[6-9][0-9]|[2-9][0-9]{2})$')
        # Every exit still runs the revoking stop handler.
        self.assertIn('aegis_auto_foreign_monitor.py --stopped\n', text)
        source = (ROOT / 'scripts/lib/aegis_auto_foreign_monitor.py').read_text()
        self.assertRegex(source, r"if monitor\(\) == 'sticky':\n\s+raise SystemExit\(3\)")


PRIVILEGED_HOOK = ('+/usr/bin/setpriv --bounding-set=-all,+net_admin,+net_raw,+sys_admin,'
                   '+sys_ptrace --inh-caps=-all --ambient-caps=-all --no-new-privs -- /bin/bash ')


class GuardHooks(unittest.TestCase):
    """B2: the client's guard hooks prove the foreign policy (BPF link
    inventory: CAP_SYS_ADMIN; legacy xtables SOCK_RAW: CAP_NET_RAW; PID1/client
    namespaces and TUN fd: CAP_SYS_PTRACE) outside the client's capability set,
    with exactly these capabilities."""

    def test_guard_never_resolves_python_from_the_working_directory(self):
        text = (ROOT / 'scripts/aegis-device-egress-guard.sh').read_text()
        head = text[:text.index('ACTION=')]
        self.assertIn('\ncd / || exit 1\n', head)
        self.assertNotIn('dirname "${BASH_SOURCE[0]}"', text[text.index('cd / || exit 1'):])


    def test_install_renders_least_privilege_guard_hooks(self):
        text = (ROOT / 'install.sh').read_text()
        for line in ('ExecStartPre=' + PRIVILEGED_HOOK + '${helper} bind\n',
                     'ExecStartPost=' + PRIVILEGED_HOOK + '${helper} capture-bind-legacy\n',
                     'ExecStopPost=' + PRIVILEGED_HOOK + '${helper} block\n'):
            self.assertEqual(text.count(line), 1, line)
        self.assertNotIn('ExecStopPost=/bin/bash ${helper} block\n', text)

    def test_guard_accepts_only_the_privileged_hook_lines(self):
        text = (ROOT / 'scripts/aegis-device-egress-guard.sh').read_text()
        block = text[text.index("hook=re.escape("):text.index("if phase=='active':")]
        helper = '/usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh'
        namespace = {'re': re, 'helper': helper}
        exec(block.split('\nneed(')[0], namespace)
        hook = namespace['hook']
        good = ''.join('%s=%s%s %s\n' % (key, PRIVILEGED_HOOK, helper, action) for key, action in (
            ('ExecStartPre', 'bind'), ('ExecStartPost', 'capture-bind-legacy'), ('ExecStopPost', 'block')))
        for key, action in (('ExecStartPre', 'bind'), ('ExecStartPost', 'capture-bind-legacy'),
                            ('ExecStopPost', 'block')):
            self.assertRegex(good, '(?m)^' + key + '=' + hook + ' ' + action + '$')
            self.assertNotRegex('%s=/bin/bash %s %s\n' % (key, helper, action),
                                '(?m)^' + key + '=' + hook + ' ' + action + '$')

    def test_native_controller_expects_the_same_dropin(self):
        import importlib.util
        if importlib.util.find_spec('tomllib') is None:
            loader_path = ROOT / 'scripts/lib/aegis_toml_loader.py'
            loader_spec = importlib.util.spec_from_file_location(
                'aegis_toml_loader_controller', loader_path)
            loader = importlib.util.module_from_spec(loader_spec)
            loader_spec.loader.exec_module(loader)
            sys.modules['tomllib'] = loader.load()
        spec = importlib.util.spec_from_file_location(
            'native_r10_device_hooks', ROOT / 'scripts/security/run-installer-auto-native-ci-r10.py')
        controller = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(controller)
        expected = controller.native_guard_dropin_expected().decode('ascii')
        helper = '/usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh'
        for key, action in (('ExecStartPre', 'bind'), ('ExecStartPost', 'capture-bind-legacy'),
                            ('ExecStopPost', 'block')):
            self.assertIn('%s=%s%s %s\n' % (key, PRIVILEGED_HOOK, helper, action), expected)

if __name__ == '__main__':
    unittest.main()
